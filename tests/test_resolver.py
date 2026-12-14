"""The resolver: ``find_work`` and ``get_work_trail`` on Todoist, with fake GitHub and
Drive actors (design §7.1, §7.2, §11.1; Gate D tests AT-D1, AT-D2, AT-D4, AT-D5,
AT-D15 and AT-E4).

Todoist is the real adapter over the fake Todoist API; GitHub and Drive are fakes that
serve fixed objects, so links out of Todoist can be followed one hop further.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from bosworth import resolver
from bosworth.actors.contract import (
    AdapterContext,
    CheckResult,
    SearchResult,
    SourceError,
    SourceObject,
)
from bosworth.actors.egress import TokenBucket
from bosworth.actors.registry import load_registry
from bosworth.adapters.todoist import TodoistAdapter, task_link
from bosworth.audit import MemoryAuditSink
from bosworth.capabilities import Services
from bosworth.policy import ADMIN_WRITE, WORK_READ, Principal, authorize, operator_scope
from bosworth.store import artifacts, repository
from bosworth.store import connections as store
from bosworth.store.db import open_store
from bosworth.store.repository import SqliteMembershipStore
from bosworth.vault import Secret, Vault, load_key
from tests._issuer import ISSUER
from tests._todoist import (
    IN,
    OUT,
    OWNER_UID,
    TOKEN,
    FakeTodoist,
    _comment,
    _task,
)
from tests.conftest import write_vault_key

REQ = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"
RESP = "0d1c2b3a-4f5e-4a6b-8c7d-9e0f1a2b3c4d"
OTHER_REQ = "11111111-2222-4333-8444-555555555555"
REPO = "dhk/bosworth"
PR_URL = "https://github.com/dhk/bosworth/pull/18"
START = datetime(2026, 12, 13, 8, 0, tzinfo=UTC)


class FakeSource:
    """A fake actor serving fixed objects. Every object's container is checked
    against the pack, as a real adapter would."""

    def __init__(
        self, actor_id: str, hosts: frozenset[str], objects=(), *, fuzzy: bool = False
    ) -> None:
        self.actor_id = actor_id
        self.fuzzy = fuzzy  # answer every search with everything, as a loose index might
        self.egress_hosts = hosts
        self.objects: dict[str, SourceObject] = {o.native_id: o for o in objects}
        self.calls: list[tuple[str, str]] = []

    def check(self, ctx: AdapterContext) -> CheckResult:
        return CheckResult("ok", account_boundary="acct_fake")

    def search(self, ctx: AdapterContext, text: str, *, limit: int = 20) -> SearchResult:
        self.calls.append(("search", text))
        needle = text.lower()
        found = [
            o
            for o in self.objects.values()
            if o.container in ctx.allowlist
            and (self.fuzzy or needle in f"{o.title}\n{o.text}".lower())
        ]
        return SearchResult(tuple(found[:limit]))

    def fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, *, link: str | None = None
    ) -> SourceObject:
        self.calls.append(("fetch", native_id))
        obj = self.objects.get(native_id)
        if obj is None or obj.kind != kind:
            raise SourceError("not_found")
        ctx.require_in_pack(obj.container, link=link)
        return obj

    def parse_link(self, kind: str, path: str) -> str | None:
        parts = path.strip("/").split("/")
        if kind == "pull_request" and len(parts) == 4 and parts[2] == "pull":
            return f"{parts[0]}/{parts[1]}#{parts[3]}"
        return None


def pull_request(number: int = 18, state: str = "open", repo: str = REPO) -> SourceObject:
    return SourceObject(
        actor_id="github",
        kind="pull_request",
        native_id=f"{repo}#{number}",
        container=repo,
        title="PR 7: resolver",
        link=f"https://github.com/{repo}/pull/{number}",
        state={"state": state, "merged": False, "checks": "success", "review_requested": False},
        identifiers=(),
        text="",
    )


def brief(task_id: str = "6Jf8B0001aaaaaaa", req: str = REQ, **extra) -> dict:
    return _task(
        task_id,
        extra.pop("project_id", IN),
        f"For Muse | {req} | Resolver research",
        f"Brief for {req}. Code: {PR_URL}",
        **extra,
    )


def world_with(*tasks: dict, comments: tuple[dict, ...] = ()) -> dict:
    return {
        "user": {"id": OWNER_UID, "full_name": "Test Owner"},
        "projects": {
            IN: {"id": IN, "name": "Agent Coordination", "is_archived": False},
            OUT: {"id": OUT, "name": "Private", "is_archived": False},
        },
        "tasks": list(tasks),
        "comments": list(comments),
    }


def findings(task_id: str = "6Jf8B0001aaaaaaa") -> dict:
    return _comment("6Jf8F0001aaaaaaa", task_id, f"From Muse | {REQ} | {RESP} | Findings")


class World:
    def __init__(self, tmp_path: Path, todoist_world: dict, *, github=(), drive=(), connect=True):
        self.db_path = tmp_path / "bosworth.db"
        key_path = write_vault_key(tmp_path / "vault-key")
        self.vault = Vault(load_key(key_path))
        self.todoist = FakeTodoist(world=todoist_world)
        self.github = FakeSource("github", frozenset({"api.github.com"}), github)
        self.drive = FakeSource("drive", frozenset({"www.googleapis.com"}), drive, fuzzy=True)
        self.registry = load_registry(
            adapters={"todoist": TodoistAdapter(), "github": self.github, "drive": self.drive}
        )
        self.now = START
        self.services = Services(
            db_path=str(self.db_path),
            registry=self.registry,
            vault=self.vault,
            trusted_issuer=ISSUER,
            transport=self.todoist.transport,
            bucket=TokenBucket(rate=1000, burst=1000),
            now=lambda: self.now,
        )
        self.conn = open_store(self.db_path)
        audit = MemoryAuditSink()
        self.tenants = {}
        for name, subject in (("a", "user_owner"), ("b", "user_other")):
            tenant = repository.create_tenant(self.conn, name=name, audit=audit, actor="t")
            self.tenants[name] = (tenant.tenant_id, subject)
            admin = self.admin(name)
            repository.add_member(self.conn, admin, issuer=ISSUER, subject=subject, role="owner")
        admin = self.admin("a")
        store.enable_pack(
            self.conn,
            admin,
            self.registry,
            self.registry.pack("agent-coordination"),
            {"todoist": [IN], "github": [REPO], "drive": ["folder0001"]},
        )
        if connect:
            for actor, secret in (("todoist", TOKEN), ("github", "gh-test"), ("drive", "dr")):
                store.connect_source(
                    self.conn, admin, self.vault, self.registry, actor_id=actor,
                    secret=Secret(secret),
                )  # fmt: skip
        self.scope = self.reader("a")

    def admin(self, name: str):
        return operator_scope(
            tenant_id=self.tenants[name][0], operation=ADMIN_WRITE, audit=MemoryAuditSink(),
            actor="tester",
        )  # fmt: skip

    def reader(self, name: str):
        tenant_id, subject = self.tenants[name]
        return authorize(
            principal=Principal(ISSUER, subject),
            tenant_id=tenant_id,
            operation=WORK_READ,
            trusted_issuer=ISSUER,
            store=SqliteMembershipStore(self.conn),
            audit=MemoryAuditSink(),
        )

    def find(self, query: str, limit: int = 5, scope=None) -> dict:
        return resolver.find_work(self.conn, scope or self.scope, self.services, query, limit)

    def trail(self, work_id: str, refresh: str = "if_stale", scope=None) -> dict | None:
        return resolver.work_trail(self.conn, scope or self.scope, self.services, work_id, refresh)

    def work_for(self, query: str = REQ) -> str:
        found = self.find(query)
        assert found["candidates"], found
        return found["candidates"][0]["work_id"]

    def counts(self) -> dict[str, int]:
        tables = ("journal_events", "artifact_versions", "observations", "relationships",
                  "relationship_evidence", "work_sources", "source_refs", "work_items")  # fmt: skip
        return {
            t: self.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608
            for t in tables
        }


def by_native(trail: dict) -> dict[str, dict]:
    return {a["native_id"]: a for a in trail["artifacts"]}


# --- find_work ---------------------------------------------------------------------


def test_find_work_on_a_task_with_a_long_handoff_thread_is_complete(tmp_path):
    # Live on lobster: 19 handoff comments carrying the UUID made Todoist read "partial".
    handoffs = tuple(
        _comment(f"6Jf8H{n:04d}aaaaaa", "6Jf8B0001aaaaaaa", f"Handoff {n} | {REQ}")
        for n in range(25)
    )
    w = World(tmp_path, world_with(brief(), comments=handoffs))
    found = w.find(REQ)
    assert found["sources"]["todoist"] == "ok"
    [candidate] = found["candidates"]
    [entry] = [e for e in candidate["evidence"] if e["provider"] == "todoist"]
    assert entry["matched_in"] == {"comment": 25, "task": 1}


def test_find_work_says_partial_when_the_artifact_cap_drops_evidence(tmp_path):
    # Copilot on PR 32: one task's handoff thread can fill the 50-artifact budget, and
    # the later matching task's evidence was dropped while Todoist still read "ok".
    handoffs = tuple(
        _comment(f"6Jf8H{n:04d}aaaaaa", "6Jf8B0001aaaaaaa", f"Handoff {n} | {REQ}")
        for n in range(resolver.MAX_ARTIFACTS)
    )
    w = World(tmp_path, world_with(brief(), brief("6Jf8B0002aaaaaaa"), comments=handoffs))
    found = w.find(REQ)
    assert found["sources"]["todoist"] == "partial"


def test_free_text_says_partial_when_hits_are_cut_to_the_limit(tmp_path):
    # Copilot on PR 32: Todoist now counts its limit by task, so 15 tasks that each
    # have a matching comment give 30 hits, and cutting them to 20 must say so.
    lunches = [_task(f"6Jf8X{n:04d}aaaaaa", IN, f"Pack the lunch {n}") for n in range(15)]
    notes = [
        _comment(f"6Jf8Y{n:04d}aaaaaa", f"6Jf8X{n:04d}aaaaaa", f"lunch note {n}") for n in range(15)
    ]
    w = World(tmp_path, world_with(*lunches, comments=tuple(notes)))
    found = w.find("lunch")
    assert len(found["unregistered_hits"]) == resolver.MAX_LIMIT
    assert found["sources"]["todoist"] == "partial"


def test_free_text_that_fits_the_limit_is_complete(tmp_path):
    lunches = [
        _task(f"6Jf8X{n:04d}aaaaaa", IN, f"Pack the lunch {n}") for n in range(resolver.MAX_LIMIT)
    ]
    w = World(tmp_path, world_with(*lunches))
    found = w.find("lunch")
    assert len(found["unregistered_hits"]) == resolver.MAX_LIMIT
    assert found["sources"]["todoist"] == "ok"


def test_find_work_says_rate_limited_when_the_limiter_stopped_the_search(tmp_path):
    w = World(tmp_path, world_with(brief(), brief("6Jf8B0002aaaaaaa")))
    w.services.bucket = TokenBucket(rate=0.0001, burst=2)
    found = w.find(REQ)
    assert found["sources"]["todoist"] == "rate_limited"


def test_find_work_registers_work_the_sources_hold(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)))
    found = w.find(REQ)
    [candidate] = found["candidates"]
    assert candidate["match"] == "exact_identifier"
    assert candidate["confidence"] == "verified"
    assert candidate["title"] == f"For Muse | {REQ} | Resolver research"
    assert {e["provider"] for e in candidate["evidence"]} == {"todoist"}
    assert found["ambiguous"] is False
    assert found["sources"]["todoist"] == "ok"
    work_id = candidate["work_id"]
    kinds = dict(repository.list_identifiers(w.conn, w.scope, work_id))
    assert kinds == {"request_uuid": REQ, "response_uuid": RESP}
    # The same identifier again, or the response UUID, finds the same single item.
    assert w.work_for(REQ) == work_id
    assert w.work_for(RESP) == work_id
    assert w.counts()["work_items"] == 1


def test_find_work_shows_each_link_once_with_what_matched_there(tmp_path):
    # Todoist has no link to a comment, so every comment carrying the UUID points at its
    # task's link. One evidence entry per link, counting the matches by kind.
    notes = tuple(
        _comment(f"6Jf8F000{n}aaaaaaa", "6Jf8B0001aaaaaaa", f"Update {n} on {REQ}")
        for n in range(2, 6)
    )
    w = World(tmp_path, world_with(brief(), comments=(findings(), *notes)))
    [candidate] = w.find(REQ)["candidates"]
    [entry] = candidate["evidence"]
    assert entry["url"].endswith("6Jf8B0001aaaaaaa")
    assert entry["kind"] == "task"
    assert entry["matched_in"] == {"comment": 5, "task": 1}
    assert entry["matched_on"] == "request_uuid"
    task_ref = repository.get_source_ref(w.conn, w.scope, entry["source_ref_id"])
    assert task_ref.kind == "task"
    # asking again does not count the same objects twice
    [again] = w.find(REQ)["candidates"][0]["evidence"]
    assert again["matched_in"] == {"comment": 5, "task": 1}


def test_find_work_counts_comments_on_a_task_that_did_not_match_under_that_task(tmp_path):
    other = _task("6Jf8B0002aaaaaaa", IN, "Follow-up", "No identifier here")
    notes = tuple(_comment(f"6Jf8F000{n}aaaaaaa", "6Jf8B0002aaaaaaa", f"See {REQ}") for n in (2, 3))
    w = World(tmp_path, world_with(brief(), other, comments=(findings(), *notes)))
    [candidate] = w.find(REQ)["candidates"]
    entries = {e["url"].rsplit("-", 1)[-1].rsplit("/", 1)[-1]: e for e in candidate["evidence"]}
    assert entries["6Jf8B0001aaaaaaa"]["matched_in"] == {"comment": 1, "task": 1}
    assert entries["6Jf8B0002aaaaaaa"]["kind"] == "comment"
    assert entries["6Jf8B0002aaaaaaa"]["matched_in"] == {"comment": 2}


def test_find_work_lists_a_link_once_when_it_matched_in_more_than_one_way(tmp_path):
    # The task matches by its link, its comment by the UUID: one link, one entry.
    w = World(tmp_path, world_with(brief(), comments=(findings(),)))
    w.work_for(REQ)
    link = task_link("6Jf8B0001aaaaaaa", "For Muse")
    [candidate] = w.find(f"{link} {REQ}")["candidates"]
    [entry] = candidate["evidence"]
    assert entry["kind"] == "task"
    assert entry["matched_in"] == {"comment": 1, "task": 1}


def test_find_work_reads_the_owner_account_before_searching(tmp_path):
    w = World(tmp_path, world_with(brief()))
    w.find(REQ)
    connection = store.active_connection(w.conn, w.scope, "todoist")
    assert connection.account_boundary == OWNER_UID
    assert w.todoist.paths()[0] == "/api/v1/user"


def test_find_work_by_link_to_an_attached_task(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)))
    work_id = w.work_for(REQ)
    link = task_link("6Jf8B0001aaaaaaa", "For Muse")
    found = w.find(f"what about {link} ?")
    assert [c["work_id"] for c in found["candidates"]] == [work_id]
    assert found["candidates"][0]["match"] == "source_link"


def test_title_text_is_only_ever_a_candidate(tmp_path):
    w = World(tmp_path, world_with(brief()))
    work_id = w.work_for(REQ)
    found = w.find("resolver research")
    assert [c["work_id"] for c in found["candidates"]] == [work_id]
    assert found["candidates"][0]["match"] == "title_text"
    assert found["candidates"][0]["confidence"] == "candidate"


def test_free_text_hits_are_shown_not_recorded(tmp_path):
    w = World(tmp_path, world_with(_task("6Jf8X0001aaaaaaa", IN, "Pack the lunch")))
    before = w.counts()
    found = w.find("lunch")
    assert found["candidates"] == []
    assert [h["matched_on"] for h in found["unregistered_hits"]] == ["free_text"]
    after = w.counts()
    assert {k: after[k] for k in after if k != "journal_events"} == {
        k: before[k] for k in before if k != "journal_events"
    }


def test_two_works_on_one_identifier_are_ambiguous(tmp_path):
    w = World(tmp_path, world_with(brief()))
    # Two registered items sharing an identifier can only come from the owner seeding
    # both; the resolver never makes a second one.
    first, _ = repository.register_observed_work(
        w.conn, w.scope, title="One", identifiers=[("request_uuid", REQ)]
    )
    w.conn.execute(
        "INSERT INTO work_items (work_id, tenant_id, title, created_by_principal, created_at)"
        " VALUES ('wk_second', ?, 'Two', 'owner', '2026-12-13T08:00:00Z')",
        (w.scope.tenant_id,),
    )
    w.conn.execute(
        "INSERT INTO work_identifiers (tenant_id, work_id, kind, value)"
        " VALUES (?, 'wk_second', 'response_uuid', ?)",
        (w.scope.tenant_id, REQ),
    )
    found = w.find(REQ)
    assert found["ambiguous"] is True
    assert {c["work_id"] for c in found["candidates"]} == {first.work_id, "wk_second"}
    [miss] = w.conn.execute("SELECT reason FROM routing_misses").fetchall()
    assert miss["reason"] == "ambiguous"


def test_at_d15_misses_are_logged_without_the_query(tmp_path, caplog):
    w = World(tmp_path, world_with(brief()))
    secret_query = "project nightingale acquisition"  # noqa: S105 (a query, not a password)
    caplog.set_level(logging.DEBUG)
    found = w.find(secret_query)
    assert found["candidates"] == [] and found["unregistered_hits"] == []
    [miss] = w.conn.execute("SELECT * FROM routing_misses").fetchall()
    assert miss["reason"] == "no_candidate"
    assert miss["query_length"] == len(secret_query)
    assert miss["query_hash"] == artifacts.query_hash(w.scope.tenant_id, secret_query)
    assert "free_text" in miss["matched_patterns"]
    assert "todoist" in miss["actors_tried"]
    for (table,) in w.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        for row in w.conn.execute(f"SELECT * FROM {table}"):  # noqa: S608
            assert "nightingale" not in " ".join(str(v) for v in tuple(row)).lower()
    assert "nightingale" not in caplog.text.lower()


# --- get_work_trail ----------------------------------------------------------------


def test_trail_recovers_brief_findings_and_linked_pull_request(tmp_path):
    w = World(
        tmp_path,
        world_with(brief(responsible_uid=OWNER_UID), comments=(findings(),)),
        github=(pull_request(),),
    )
    trail = w.trail(w.work_for(REQ), refresh="always")
    arts = by_native(trail)
    assert set(arts) == {"6Jf8B0001aaaaaaa", "6Jf8F0001aaaaaaa", f"{REPO}#18"}
    assert arts["6Jf8B0001aaaaaaa"]["stage"] == "brief"
    assert arts["6Jf8F0001aaaaaaa"]["stage"] == "findings"
    assert arts[f"{REPO}#18"]["stage"] == "engineering"
    assert [s["stage"] for s in trail["stages"]] == ["brief", "findings", "engineering"]
    assert all(a["freshness"] == "fresh" and a["canonical"] is None for a in trail["artifacts"])
    ids = {a["native_id"]: a["artifact_id"] for a in trail["artifacts"]}
    rels = {(r["from"], r["to"], r["type"], r["verification"]) for r in trail["relationships"]}
    assert (
        ids["6Jf8F0001aaaaaaa"],
        ids["6Jf8B0001aaaaaaa"],
        "mentions_identifier",
        "verified",
    ) in rels
    assert (ids["6Jf8B0001aaaaaaa"], ids[f"{REPO}#18"], "links_to", "verified") in rels
    assert all(r["evidence"] for r in trail["relationships"])
    kinds = [i["kind"] for i in trail["interventions"]]
    assert kinds == ["task_waits_on_owner"]
    assert trail["interventions"][0]["evidence"]
    assert trail["sources"] == {"drive": "ok", "github": "ok", "todoist": "ok"}
    assert trail["missing"] == []
    assert trail["complete"] is True
    assert set(trail["identifiers"]) == {REQ, RESP}


def test_brief_without_findings_is_a_missing_deliverable(tmp_path):
    w = World(tmp_path, world_with(brief()), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert "missing_deliverable" in [i["kind"] for i in trail["interventions"]]
    assert trail["missing"][0]["expected"] == "findings for the brief"
    assert trail["complete"] is False


def test_task_assigned_to_someone_else_needs_no_one(tmp_path):
    w = World(
        tmp_path,
        world_with(brief(responsible_uid="99999"), comments=(findings(),)),
        github=(pull_request(),),
    )
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert trail["interventions"] == []


def test_at_d1_a_lookalike_is_never_attached(tmp_path):
    decoys = (
        brief("6Jf8D0001aaaaaaa", req=OTHER_REQ),  # same words, another request
        _task("6Jf8D0002aaaaaaa", IN, "For Muse | Resolver research"),  # no identifier
    )
    w = World(
        tmp_path,
        world_with(brief(), *decoys, comments=(findings(),)),
        github=(pull_request(),),
    )
    work_id = w.work_for(REQ)
    trail = w.trail(work_id, refresh="always")
    assert not {"6Jf8D0001aaaaaaa", "6Jf8D0002aaaaaaa"} & set(by_native(trail))
    attached = {r.native_id for r in repository.list_work_sources(w.conn, w.scope, work_id)}
    assert not {"6Jf8D0001aaaaaaa", "6Jf8D0002aaaaaaa"} & attached


def test_at_d1_a_loose_search_hit_without_the_identifier_is_not_attached(tmp_path):
    lookalike = SourceObject(
        actor_id="drive",
        kind="file",
        native_id="1AbCdEfGhIjKlMnOp",
        container="folder0001",
        title="For Muse | Resolver research",
        link="https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp",
        state={"trashed": False},
    )
    w = World(
        tmp_path,
        world_with(brief(), comments=(findings(),)),
        github=(pull_request(),),
        drive=(lookalike,),
    )
    work_id = w.work_for(REQ)
    trail = w.trail(work_id, refresh="always")
    assert "1AbCdEfGhIjKlMnOp" not in by_native(trail)
    attached = {r.native_id for r in repository.list_work_sources(w.conn, w.scope, work_id)}
    assert "1AbCdEfGhIjKlMnOp" not in attached


def test_at_d2_duplicates_that_disagree_are_conflicting_and_kept(tmp_path):
    w = World(
        tmp_path,
        world_with(brief(), brief("6Jf8B0002aaaaaaa", checked=True), comments=(findings(),)),
        github=(pull_request(),),
    )
    trail = w.trail(w.work_for(REQ), refresh="always")
    arts = by_native(trail)
    assert {"6Jf8B0001aaaaaaa", "6Jf8B0002aaaaaaa"} <= set(arts)
    [dup] = [r for r in trail["relationships"] if r["type"] == "duplicate_candidate"]
    assert dup["verification"] == "conflicting"
    assert {dup["from"], dup["to"]} == {
        arts["6Jf8B0001aaaaaaa"]["artifact_id"],
        arts["6Jf8B0002aaaaaaa"]["artifact_id"],
    }
    assert len(dup["evidence"]) == 2
    assert arts["6Jf8B0001aaaaaaa"]["current"]["state"]["completed"] is False
    assert arts["6Jf8B0002aaaaaaa"]["current"]["state"]["completed"] is True
    assert {r.method for r in w.todoist.requests} == {"GET"}
    assert {c for c, _ in w.github.calls} <= {"search", "fetch"}


def test_at_d4_duplicates_that_agree_stay_candidates(tmp_path):
    w = World(
        tmp_path,
        world_with(brief(), brief("6Jf8B0002aaaaaaa"), comments=(findings(),)),
        github=(pull_request(),),
    )
    trail = w.trail(w.work_for(REQ), refresh="always")
    [dup] = [r for r in trail["relationships"] if r["type"] == "duplicate_candidate"]
    assert dup["verification"] == "candidate"
    assert len(trail["artifacts"]) == 4  # neither duplicate merged away


def test_at_d5_a_deleted_object_keeps_its_versions(tmp_path):
    todoist = world_with(brief(), comments=(findings(),))
    w = World(tmp_path, todoist, github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    todoist["comments"].clear()  # the findings comment is deleted
    trail = w.trail(work_id, refresh="always")
    gone = by_native(trail)["6Jf8F0001aaaaaaa"]
    assert gone["current"]["status"] == "not_found"
    assert gone["version"]["versions"] >= 1 and gone["version"]["version_id"]
    assert trail["complete"] is False


def test_at_d5_an_object_moved_out_of_the_pack_is_inaccessible(tmp_path):
    todoist = world_with(brief(), comments=(findings(),))
    w = World(tmp_path, todoist, github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    todoist["tasks"][0]["project_id"] = OUT
    trail = w.trail(work_id, refresh="always")
    moved = by_native(trail)["6Jf8B0001aaaaaaa"]
    assert moved["current"]["status"] == "inaccessible"
    assert moved["version"]["versions"] >= 1
    assert trail["complete"] is False


def test_an_outage_leaves_artifacts_unknown_not_absent(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    first = w.trail(work_id, refresh="always")
    w.todoist.status = 503
    trail = w.trail(work_id, refresh="always")
    assert set(by_native(trail)) == set(by_native(first))
    todoist_items = [a for a in trail["artifacts"] if a["provider"] == "todoist"]
    assert {a["freshness"] for a in todoist_items} == {"unknown"}
    assert {a["current"]["status"] for a in todoist_items} == {"ok"}
    assert trail["sources"]["todoist"] == "failed"
    assert trail["complete"] is False


def test_at_e4_resolving_unchanged_sources_again_writes_nothing(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    settled = w.counts()
    for _ in range(3):
        w.now += timedelta(minutes=1)
        w.trail(work_id, refresh="always")
        w.find(REQ)
    assert w.counts() == settled


def test_a_changed_source_adds_one_version(tmp_path):
    todoist = world_with(brief(), comments=(findings(),))
    w = World(tmp_path, todoist, github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    todoist["tasks"][0]["checked"] = True
    trail = w.trail(work_id, refresh="always")
    task = by_native(trail)["6Jf8B0001aaaaaaa"]
    assert task["version"]["versions"] == 2
    assert task["current"]["state"]["completed"] is True
    changes = w.conn.execute(
        "SELECT COUNT(*) FROM journal_events WHERE type = 'version_changed'"
    ).fetchone()[0]
    assert changes == 1


def test_refresh_never_calls_no_source_and_reports_staleness(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    calls = len(w.todoist.requests), len(w.github.calls)
    w.now += timedelta(minutes=20)
    trail = w.trail(work_id, refresh="never")
    assert (len(w.todoist.requests), len(w.github.calls)) == calls
    assert {a["freshness"] for a in trail["artifacts"]} == {"stale"}
    assert "stale_source" in [i["kind"] for i in trail["interventions"]]
    assert trail["complete"] is False


def test_if_stale_reads_again_only_when_stale(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    calls = len(w.todoist.requests)
    w.now += timedelta(minutes=5)
    assert w.trail(work_id)["complete"] is True
    assert len(w.todoist.requests) == calls
    w.now += timedelta(minutes=15)
    assert w.trail(work_id)["complete"] is True
    assert len(w.todoist.requests) > calls


def test_unconnected_source_asks_to_reconnect(tmp_path):
    w = World(tmp_path, world_with(brief()), connect=False)
    found = w.find(REQ)
    assert found["candidates"] == []
    assert found["sources"]["todoist"] == "not_configured"
    work, _ = repository.register_observed_work(
        w.conn, w.scope, title="Seeded", identifiers=[("request_uuid", REQ)]
    )
    trail = w.trail(work.work_id, refresh="always")
    assert trail["sources"]["todoist"] == "not_configured"
    assert {i["kind"] for i in trail["interventions"]} == {"reconnect_source"}
    assert trail["complete"] is False


def test_link_outside_the_pack_is_reported_not_read(tmp_path):
    other = pull_request(number=3, repo="someone/else")
    task = brief()
    task["description"] += " Also https://github.com/someone/else/pull/3"
    w = World(tmp_path, world_with(task, comments=(findings(),)), github=(pull_request(), other))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert "someone/else#3" not in by_native(trail)
    assert trail["outside_pack"] == [
        {
            "provider": "github",
            "kind": "pull_request",
            "url": "https://github.com/someone/else/pull/3",
        }
    ]
    assert trail["complete"] is False


def test_unknown_hosts_in_links_are_never_fetched(tmp_path):
    task = brief()
    task["description"] += " https://evil.example/steal"
    w = World(tmp_path, world_with(task, comments=(findings(),)), github=(pull_request(),))
    w.trail(w.work_for(REQ), refresh="always")
    assert {r.url.host for r in w.todoist.requests} == {"api.todoist.com"}


def test_other_tenant_work_reads_as_absent(tmp_path):
    w = World(tmp_path, world_with(brief()))
    work_id = w.work_for(REQ)
    assert w.trail(work_id, scope=w.reader("b")) is None
    assert w.trail("wk_" + uuid.uuid4().hex) is None
    assert w.find(REQ, scope=w.reader("b"))["candidates"] == []


def test_trail_artifact_cap_marks_the_trail_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(resolver, "MAX_ARTIFACTS", 2)
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert len(trail["artifacts"]) == 2
    assert trail["complete"] is False


def test_trail_is_read_from_the_registry_shape(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert set(trail) == {
        "work_id", "title", "identifiers", "stages", "artifacts", "relationships",
        "assertions", "open_loops", "decisions", "interventions", "missing",
        "outside_pack", "sources", "source_reasons", "complete",
    }  # fmt: skip
    first = trail["artifacts"][0]
    assert set(first) == {
        "artifact_id", "provider", "kind", "native_id", "url", "title", "stage",
        "current", "version", "canonical", "freshness",
    }  # fmt: skip


# --- Copilot review of PR 25 ---------------------------------------------------------


def linked_pr(number: int, to: int | None) -> SourceObject:
    links = (f"https://github.com/{REPO}/pull/{to}",) if to else ()
    return SourceObject(
        actor_id="github", kind="pull_request", native_id=f"{REPO}#{number}", container=REPO,
        title=f"PR number {number}", link=f"https://github.com/{REPO}/pull/{number}",
        state={"state": "open", "merged": False, "checks": "success",
               "review_requested": False},
        links=links,
    )  # fmt: skip


def test_hop_limit_holds_across_refreshes(tmp_path):
    """brief → #18 → #19 → #20: only #18 is inside two hops, however often it runs."""
    w = World(
        tmp_path,
        world_with(brief(), comments=(findings(),)),
        github=(linked_pr(18, 19), linked_pr(19, 20), linked_pr(20, None)),
    )
    work_id = w.work_for(REQ)
    for _ in range(3):
        w.now += timedelta(minutes=1)
        trail = w.trail(work_id, refresh="always")
    assert f"{REPO}#18" in by_native(trail)
    assert not {f"{REPO}#19", f"{REPO}#20"} & set(by_native(trail))


def test_cached_trail_keeps_the_artifact_cap(tmp_path, monkeypatch):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    monkeypatch.setattr(resolver, "MAX_ARTIFACTS", 2)
    trail = w.trail(work_id, refresh="never")
    assert len(trail["artifacts"]) == 2
    assert trail["complete"] is False


def test_a_failed_read_stays_unknown_until_a_good_read(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    w.todoist.status = 503
    w.now += timedelta(minutes=1)
    w.trail(work_id, refresh="always")
    calls = len(w.todoist.requests)
    w.now += timedelta(minutes=1)
    trail = w.trail(work_id)
    todoist_items = [a for a in trail["artifacts"] if a["provider"] == "todoist"]
    assert {a["freshness"] for a in todoist_items} == {"unknown"}
    assert len(w.todoist.requests) > calls  # if_stale retried the source
    assert trail["complete"] is False
    w.todoist.status = None
    w.now += timedelta(minutes=1)
    trail = w.trail(work_id)
    assert {a["freshness"] for a in trail["artifacts"]} == {"fresh"}


def test_find_work_adds_the_response_uuid_to_known_work(tmp_path):
    todoist = world_with(brief())
    w = World(tmp_path, todoist, github=(pull_request(),))
    work_id = w.work_for(REQ)
    todoist["comments"].append(findings())
    w.now += timedelta(minutes=1)
    w.find(REQ)
    values = {v for _, v in repository.list_identifiers(w.conn, w.scope, work_id)}
    assert RESP in values


def test_first_trail_after_find_work_resolves_links(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ))
    assert f"{REPO}#18" in by_native(trail)
    assert any(r["type"] == "links_to" for r in trail["relationships"])


def test_cached_trail_keeps_what_the_last_resolution_left_open(tmp_path):
    other = pull_request(number=3, repo="someone/else")
    task = brief()
    task["description"] += " Also https://github.com/someone/else/pull/3"
    w = World(tmp_path, world_with(task, comments=(findings(),)), github=(pull_request(), other))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    w.now += timedelta(minutes=2)
    trail = w.trail(work_id)
    assert trail["outside_pack"] and trail["complete"] is False


def test_deleted_findings_bring_back_the_missing_deliverable(tmp_path):
    todoist = world_with(brief(), comments=(findings(),))
    w = World(tmp_path, todoist, github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.trail(work_id, refresh="always")
    todoist["comments"].clear()
    w.now += timedelta(minutes=1)
    trail = w.trail(work_id, refresh="always")
    assert "missing_deliverable" in [i["kind"] for i in trail["interventions"]]
    assert by_native(trail)["6Jf8F0001aaaaaaa"]["stage"] == "findings"  # history kept
