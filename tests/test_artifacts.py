"""The artifact registry (design §8): versions, observations, fetch status,
relationships and routing misses, each scoped to one tenant."""

from __future__ import annotations

import pytest

from bosworth.audit import MemoryAuditSink
from bosworth.policy import ADMIN_WRITE, operator_scope
from bosworth.store import artifacts, repository
from bosworth.store.db import open_store

REQ = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"


@pytest.fixture
def db(tmp_path):
    conn = open_store(tmp_path / "bosworth.db")
    audit = MemoryAuditSink()
    tenants = [
        repository.create_tenant(conn, name=n, audit=audit, actor="t").tenant_id for n in ("a", "b")
    ]
    yield conn, [scope(t) for t in tenants]
    conn.close()


def scope(tenant_id: str):
    return operator_scope(
        tenant_id=tenant_id, operation=ADMIN_WRITE, audit=MemoryAuditSink(), actor="tester"
    )


def ref(conn, s, native_id: str = "t1") -> str:
    found, _ = repository.upsert_source_ref(
        conn, s, provider="todoist", account_boundary="u1", native_id=native_id, kind="task"
    )
    return found.source_ref_id


def observe(conn, s, source_ref_id: str, completed: bool = False, now: str | None = None):
    return artifacts.record_observation(
        conn, s, source_ref_id=source_ref_id, kind="task", title="For Muse",
        location="https://app.todoist.com/app/task/t1",
        facts={"state": {"completed": completed}}, body="secret body text", now=now,
    )  # fmt: skip


def count(conn, table: str) -> int:
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608


def test_the_same_state_twice_adds_nothing_but_the_fetch_time(db):
    conn, (a, _) = db
    r = ref(conn, a)
    first = observe(conn, a, r, now="2026-12-13T08:00:00Z")
    again = observe(conn, a, r, now="2026-12-13T08:05:00Z")
    assert first.new_version and not again.new_version and not again.changed
    assert again.version_id == first.version_id and again.obs_id == first.obs_id
    assert count(conn, "artifact_versions") == 1 and count(conn, "observations") == 1
    current = artifacts.latest(conn, a, r)
    assert current.observed_at == "2026-12-13T08:00:00Z"
    assert current.fetched_at == "2026-12-13T08:05:00Z"


def test_a_new_state_is_a_new_version_and_journaled_once(db):
    conn, (a, _) = db
    r = ref(conn, a)
    observe(conn, a, r)
    changed = observe(conn, a, r, completed=True)
    assert changed.new_version and changed.changed
    observe(conn, a, r, completed=True)
    assert artifacts.version_count(conn, a, r) == 2
    assert artifacts.latest(conn, a, r).facts["state"]["completed"] is True
    kinds = [row[0] for row in conn.execute("SELECT type FROM journal_events")]
    assert kinds.count("version_changed") == 1


def test_the_body_is_never_stored(db):
    conn, (a, _) = db
    observe(conn, a, ref(conn, a))
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        for row in conn.execute(f"SELECT * FROM {table}"):  # noqa: S608
            assert "secret body" not in " ".join(str(v) for v in tuple(row))


def test_a_fetch_failure_keeps_every_version(db):
    conn, (a, _) = db
    r = ref(conn, a)
    observe(conn, a, r)
    artifacts.record_fetch_failure(conn, a, r, "not_found")
    artifacts.record_fetch_failure(conn, a, r, "not_found")
    assert artifacts.fetch_status(conn, a, r) == "not_found"
    assert artifacts.version_count(conn, a, r) == 1
    assert artifacts.latest(conn, a, r) is not None
    kinds = [row[0] for row in conn.execute("SELECT type FROM journal_events")]
    assert kinds.count("source_fetch_failed") == 1
    with pytest.raises(ValueError):
        artifacts.record_fetch_failure(conn, a, r, "ok")


def test_relationships_accumulate_evidence_and_journal_conflicts(db):
    conn, (a, _) = db
    r1, r2 = ref(conn, a, "t1"), ref(conn, a, "t2")
    o1, o2 = observe(conn, a, r1).obs_id, observe(conn, a, r2, completed=True).obs_id
    rel = artifacts.relate(
        conn, a, from_ref=r1, to_ref=r2, type="duplicate_candidate", verification="candidate",
        evidence=[o1],
    )  # fmt: skip
    again = artifacts.relate(
        conn, a, from_ref=r1, to_ref=r2, type="duplicate_candidate",
        verification="conflicting", evidence=[o2],
    )  # fmt: skip
    assert again.rel_id == rel.rel_id and again.verification == "conflicting"
    assert set(again.evidence) == {o1, o2}
    kinds = [row[0] for row in conn.execute("SELECT type FROM journal_events")]
    assert kinds.count("relationship_conflict_detected") == 1
    assert [x.rel_id for x in artifacts.relationships_among(conn, a, [r1, r2])] == [rel.rel_id]
    assert artifacts.relationships_among(conn, a, [r1]) == []


def test_relationships_stay_inside_the_tenant(db):
    conn, (a, b) = db
    mine, theirs = ref(conn, a, "t1"), ref(conn, b, "t9")
    their_obs = observe(conn, b, theirs).obs_id
    with pytest.raises(ValueError):
        artifacts.relate(
            conn, a, from_ref=mine, to_ref=theirs, type="links_to", verification="verified"
        )
    other = ref(conn, a, "t2")
    rel = artifacts.relate(
        conn, a, from_ref=mine, to_ref=other, type="links_to", verification="verified",
        evidence=[their_obs],
    )  # fmt: skip
    assert rel.evidence == ()  # another tenant's observation cannot be cited
    assert artifacts.relationships_among(conn, b, [mine, other]) == []
    assert artifacts.latest(conn, a, theirs) is None


def test_attach_needs_both_sides_in_the_tenant(db):
    conn, (a, b) = db
    work = repository.create_work(conn, a, title="W", identifiers=[("request_uuid", REQ)])
    mine, theirs = ref(conn, a, "t1"), ref(conn, b, "t9")
    obs = observe(conn, a, mine).obs_id
    assert artifacts.attach(conn, a, work_id=work.work_id, source_ref_id=mine, obs_id=obs)
    assert not artifacts.attach(conn, a, work_id=work.work_id, source_ref_id=mine, obs_id=obs)
    assert not artifacts.attach(conn, b, work_id=work.work_id, source_ref_id=theirs, obs_id=obs)
    assert artifacts.works_for_source(conn, a, mine) == [work.work_id]
    assert artifacts.works_for_source(conn, b, mine) == []


def test_misses_hold_a_hash_never_the_query(db):
    conn, (a, _) = db
    artifacts.record_miss(
        conn, a, reason="no_candidate", query="the nightingale deal", matched_patterns=["x"],
        actors_tried=["todoist"], result_counts={"candidates": 0},
    )  # fmt: skip
    row = conn.execute("SELECT * FROM routing_misses").fetchone()
    assert "nightingale" not in " ".join(str(v) for v in tuple(row))
    assert row["query_length"] == len("the nightingale deal")
    with pytest.raises(ValueError):
        artifacts.record_miss(
            conn, a, reason="bored", query="q", matched_patterns=[], actors_tried=[],
            result_counts={},
        )  # fmt: skip


def test_observed_work_is_keyed_by_uuids_only_and_never_doubled(db):
    conn, (a, _) = db
    with pytest.raises(ValueError):
        repository.register_observed_work(conn, a, title="x", identifiers=[("pr", "18")])
    with pytest.raises(ValueError):
        repository.register_observed_work(conn, a, title="x", identifiers=[])
    first, created = repository.register_observed_work(
        conn, a, title="Brief\x07 title", identifiers=[("request_uuid", REQ)]
    )
    assert created and first.title == "Brief title"
    second, created = repository.register_observed_work(
        conn, a, title="Other", identifiers=[("request_uuid", REQ)]
    )
    assert not created and second.work_id == first.work_id
    assert repository.add_observed_identifier(conn, a, first.work_id, "response_uuid", "r1")
    assert not repository.add_observed_identifier(conn, a, first.work_id, "response_uuid", "r1")


def test_writes_refuse_another_tenants_artifact(db):
    """Copilot finding on PR 25: the status upsert keyed only on the reference, so
    tenant A could overwrite tenant B's fetch status."""
    conn, (a, b) = db
    theirs = ref(conn, b)
    observe(conn, b, theirs)
    with pytest.raises(ValueError, match="this tenant"):
        artifacts.record_fetch_failure(conn, a, theirs, "not_found")
    with pytest.raises(ValueError, match="this tenant"):
        observe(conn, a, theirs)
    assert artifacts.fetch_status(conn, b, theirs) == "ok"
    assert artifacts.version_count(conn, b, theirs) == 1


def test_latest_follows_fetch_order_not_insert_order(db):
    """Copilot finding on PR 25: re-reading an older state in the same second as a
    newer one must make the older state current again."""
    conn, (a, _) = db
    r = ref(conn, a)
    observe(conn, a, r, completed=False, now="2026-12-13T08:00:00Z")
    observe(conn, a, r, completed=True, now="2026-12-13T08:00:01Z")
    observe(conn, a, r, completed=False, now="2026-12-13T08:00:01Z")
    assert artifacts.latest(conn, a, r).facts["state"]["completed"] is False


def test_an_unavailable_read_is_kept_until_a_good_read(db):
    conn, (a, _) = db
    r = ref(conn, a)
    observe(conn, a, r)
    artifacts.record_fetch_failure(conn, a, r, "unavailable")
    assert artifacts.fetch_status(conn, a, r) == "unavailable"
    observe(conn, a, r)
    assert artifacts.fetch_status(conn, a, r) == "ok"
