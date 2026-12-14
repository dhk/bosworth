"""Packet fixes, PR A (resume packet fix spec, 2026-12-13): changes 1 and 3, and the
cause of the Todoist "failed" read on the 2026-12-13 ``assemble_context`` run.

The cause: a work item has two identifiers (request and response UUID) and the trail
refresh searched every source once per identifier under one 25-second tool deadline.
Todoist's search reads every task's comments, so the second identifier's search
started with the deadline spent and was marked failed, and link expansion got no time.
"""

from __future__ import annotations

import dataclasses

import httpx

from bosworth import resolver
from bosworth.actors.manifest import ManifestError
from bosworth.actors.pack import parse_pack
from tests._todoist import _comment, _task
from tests.test_assembler import assemble
from tests.test_resolver import (
    IN,
    OWNER_UID,
    PR_URL,
    REPO,
    REQ,
    RESP,
    World,
    brief,
    by_native,
    findings,
    pull_request,
    world_with,
)

TASK = "6Jf8B0001aaaaaaa"


def at(day: int, hour: int = 9) -> str:
    return f"2026-12-{day:02d}T{hour:02d}:00:00.000000Z"


def comment(n: int, text: str, when: str) -> dict:
    return dict(_comment(f"6Jf8K{n:04d}aaaaaa", TASK, text), posted_at=when)


class Clock:
    """A monotonic clock that each Todoist request moves on by ``cost`` seconds."""

    def __init__(self, w: World, cost: float) -> None:
        self.t = 0.0
        self.cost = cost
        self.requests: list[tuple[str, str]] = []
        handler = w.todoist.handler

        def slow(request: httpx.Request) -> httpx.Response:
            self.t += self.cost
            self.requests.append((request.url.path, request.url.query.decode()))
            return handler(request)

        w.services = dataclasses.replace(
            w.services, monotonic=lambda: self.t, transport=httpx.MockTransport(slow)
        )


def todoist_fails(w: World) -> None:
    w.services = dataclasses.replace(
        w.services, transport=httpx.MockTransport(lambda r: httpx.Response(500))
    )


# --- the cause: the second identifier starved the deadline --------------------------


def test_the_second_identifier_reads_nothing_from_todoist_again(tmp_path):
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)  # learns the response UUID from the findings
    clock = Clock(w, cost=0.0)
    trail = w.trail(work_id, refresh="always")
    assert set(trail["identifiers"]) == {REQ, RESP}
    listings = [r for r in clock.requests if r[0] in ("/api/v1/tasks", "/api/v1/comments")]
    assert listings and len(listings) == len(set(listings)), listings


def test_a_slow_todoist_no_longer_reads_as_failed_on_a_two_identifier_work(tmp_path):
    # Each request costs 5 s: one search is 15 s, so a second full search would pass
    # the 25 s deadline (the 2026-12-13 run). Read once, it fits, and links are followed.
    w = World(tmp_path, world_with(brief(), comments=(findings(),)), github=(pull_request(),))
    work_id = w.work_for(REQ)
    Clock(w, cost=5.0)
    trail = w.trail(work_id, refresh="always")
    assert trail["sources"]["todoist"] == "ok"
    assert trail["sources"]["github"] == "ok"
    assert f"{REPO}#18" in by_native(trail)


def test_running_out_of_time_after_a_good_read_is_partial_not_failed(tmp_path):
    w = World(tmp_path, world_with(brief()))
    clock = Clock(w, cost=0.0)
    todoist = w.registry.actor("todoist")
    with resolver._Sources(w.conn, w.scope, w.services) as sources:
        assert sources.search(todoist, REQ)
        clock.t = 1000.0  # past the deadline
        assert sources.search(todoist, RESP) == ()
        assert sources.status["todoist"] == "partial"
    with resolver._Sources(w.conn, w.scope, w.services) as sources:
        clock.t += 1000.0  # this call has read nothing yet
        assert sources.search(todoist, REQ) == ()
        assert sources.status["todoist"] == "failed"


# --- change 3: keep the trail when a read fails ---------------------------------------


def test_links_are_kept_with_the_artifact_as_ids_and_links_only(tmp_path):
    w = World(tmp_path, world_with(brief()), github=(pull_request(),))
    w.work_for(REQ)
    row = w.conn.execute(
        "SELECT o.facts_json FROM observations o JOIN source_refs s"
        " ON s.source_ref_id = o.source_ref_id WHERE s.native_id = ?",
        (TASK,),
    ).fetchone()
    assert PR_URL in row["facts_json"]
    assert "Brief for" not in row["facts_json"]  # the description itself is not kept


def test_with_todoist_failing_previously_linked_prs_still_appear(tmp_path):
    # find_work reads the brief (which links PR 18) but follows no links. Then Todoist
    # fails: the trail follows the link kept with the brief, and PR 18 is read live.
    w = World(tmp_path, world_with(brief()), github=(pull_request(),))
    work_id = w.work_for(REQ)
    todoist_fails(w)
    trail = w.trail(work_id, refresh="always")
    assert trail["sources"]["todoist"] == "failed"
    arts = by_native(trail)
    assert f"{REPO}#18" in arts
    assert arts[f"{REPO}#18"]["freshness"] == "fresh"
    assert arts[TASK]["freshness"] == "unknown"  # never reported as fresh or absent


def test_a_link_shared_by_many_comments_is_fetched_once(tmp_path):
    notes = tuple(comment(n, f"Update {n} | {REQ} | {PR_URL}", at(3, n)) for n in range(1, 9))
    w = World(tmp_path, world_with(brief(), comments=notes), github=(pull_request(),))
    work_id = w.work_for(REQ)
    w.github.calls.clear()
    w.trail(work_id, refresh="always")
    assert w.github.calls.count(("fetch", f"{REPO}#18")) == 1


def test_comments_do_not_crowd_linked_prs_out_and_the_cap_is_reported(tmp_path):
    flood = tuple(
        comment(n, f"Handoff {n} | {REQ}", at(1 + n // 24, n % 24))
        for n in range(resolver.MAX_ARTIFACTS + 10)
    )
    w = World(tmp_path, world_with(brief(), comments=flood), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ), refresh="always")
    arts = by_native(trail)
    assert f"{REPO}#18" in arts  # linked from the brief, after 60 comments
    assert len(arts) <= resolver.MAX_ARTIFACTS
    kept = {n for n in arts if n.startswith("6Jf8K")}
    newest = {f"6Jf8K{n:04d}aaaaaa" for n in range(len(flood) - len(kept), len(flood))}
    assert kept == newest  # the newest comments stay, the oldest go
    [cap] = [m for m in trail["missing"] if "artifact limit" in str(m["reason"])]
    assert cap["expected"].endswith("more artifact(s)") and int(cap["expected"].split()[0]) > 0
    assert trail["sources"]["todoist"] == "partial"  # it said evidence was left out
    assert trail["complete"] is False


# --- change 1: state the next action --------------------------------------------------


def next_action_world(tmp_path, *notes: dict) -> tuple[World, str]:
    task = _task(
        TASK,
        IN,
        f"For Muse | {REQ} | Resolver research",
        f"Brief for {REQ}. Code: {PR_URL}\nNext actor: Dave. Next action: review PR 13.",
        responsible_uid=OWNER_UID,
    )
    w = World(tmp_path, world_with(task, comments=notes), github=(pull_request(),))
    return w, w.work_for(REQ)


def test_the_packet_reports_the_newest_cited_next_action(tmp_path):
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"Update | {REQ}\nNext actor: Dave. Next action: review PR 13.", at(12)),
        comment(2, f"Update | {REQ}\nNext actor: DHK\nNext action: run the update.", at(13)),
        comment(3, f"Note | {REQ} | no handoff lines here", at(13, 10)),
    )
    result = assemble(w, work_id)
    packet = result["packet"]
    lines = packet.splitlines()
    line = next(x for x in lines if x.startswith("Next action:"))
    assert '"run the update"' in line and "2026-12-13" in line
    assert "review PR 13" not in line
    # The cited comment is the one the next action came from: listed first in the
    # trail, and its number is the comments' task link (numbers are per URL since PR B).
    cite = int(line.split("[")[1].split("]")[0])
    sources = lines[lines.index("Sources:") + 1 :]
    assert sources[cite - 1] == f"[{cite}] https://app.todoist.com/app/task/{TASK}"
    cited = result["included"][0]
    assert (
        by_native(w.trail(work_id, refresh="never"))["6Jf8K0002aaaaaa"]["artifact_id"]
        == (cited["artifact_id"])
    )
    assert any(x.startswith("Next actor:") and '"DHK"' in x for x in lines)


def test_the_next_action_reads_markdown_and_same_line_forms(tmp_path):
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"Done | {REQ}. **Next actor:** Claude. **Next action:** open PR A.", at(13)),
    )
    packet = assemble(w, work_id)["packet"]
    assert '"open PR A"' in packet and '"Claude"' in packet


def test_the_packet_says_so_when_there_is_no_next_action(tmp_path):
    w, work_id = next_action_world(tmp_path, comment(1, f"Update | {REQ}", at(13)))
    packet = assemble(w, work_id)["packet"]
    assert "Next action: none stated in the newest comments" in packet


def test_the_next_action_is_never_stored(tmp_path):
    w, work_id = next_action_world(
        tmp_path, comment(1, f"Update | {REQ}\nNext action: rotate the zebra.", at(13))
    )
    assert "rotate the zebra" in assemble(w, work_id)["packet"]
    dump = "\n".join(w.conn.iterdump())
    assert "zebra" not in dump


def test_the_next_action_says_when_the_comment_could_not_be_read(tmp_path):
    w, work_id = next_action_world(
        tmp_path, comment(1, f"Update | {REQ}\nNext action: run the update.", at(13))
    )
    w.trail(work_id, refresh="always")
    todoist_fails(w)
    packet = assemble(w, work_id)["packet"]
    assert "Next action: could not be read just now" in packet


def test_the_pack_keeps_the_next_action_pattern():
    pack = {
        "schema": 1,
        "id": "demo",
        "name": "Demo",
        "description": "d",
        "actors": ["todoist"],
        "next_action": {"actor": r"(?i)next actor:\s*(?P<who>\w+)", "action": "x(?P<value>y)"},
    }
    try:
        parse_pack(pack)
    except ManifestError as exc:
        assert "next_action.actor" in str(exc)
    else:  # pragma: no cover - the test fails here
        raise AssertionError("a pattern without a value group was accepted")
    pack["next_action"]["actor"] = r"(?i)next actor:\s*(?P<value>\w+)"
    parsed = parse_pack(pack)
    assert parsed.next_action is not None
    assert parsed.next_action.action.search("xy").group("value") == "y"


def test_the_shipped_pack_reads_the_protocol_lines():
    from bosworth.actors.registry import load_registry

    rule = load_registry().pack("agent-coordination").next_action
    text = "Merged.\nNext actor: Dave reviews PR 13\nNext action: review PR 13. Completion: x"
    assert rule.actor.search(text).group("value").strip() == "Dave reviews PR 13"
    assert rule.action.search(text).group("value").strip() == "review PR 13"


# --- Copilot review of PR A (one round) -------------------------------------------------


def _many_prs_world(tmp_path, comments: int, prs: int) -> tuple[World, str]:
    notes = tuple(
        comment(n, f"Handoff {n} | {REQ}", at(1 + n // 24, n % 24)) for n in range(comments)
    )
    linked = tuple(pull_request(number=100 + n) for n in range(prs))
    task = brief()
    task["description"] += " " + " ".join(p.link for p in linked)
    w = World(tmp_path, world_with(task, comments=notes), github=linked)
    return w, w.work_for(REQ)


def test_comments_matched_before_a_listing_is_cut_short_are_kept(monkeypatch):
    # The task's own text does not carry the identifier; only its comments do. The
    # listing is cut after its first page: that page's match is still evidence.
    from bosworth.adapters import todoist
    from tests._todoist import FakeTodoist, context

    monkeypatch.setattr(todoist, "MAX_PAGES", 1)
    notes = (comment(1, f"Handoff | {REQ}", at(12)), comment(2, f"Again | {REQ}", at(13)))
    chore = _task(TASK, IN, "Chore", "no identifier here")
    fake = FakeTodoist(world=world_with(chore, comments=notes), page_size=1)
    result = todoist.ADAPTER.search(context(fake), REQ)
    assert [o.native_id for o in result.objects] == ["6Jf8K0001aaaaaa"]
    assert result.partial


def test_comments_matched_before_the_deadline_are_kept():
    from bosworth.adapters import todoist
    from tests._todoist import FakeTodoist, context

    notes = (comment(1, f"Handoff | {REQ}", at(12)), comment(2, f"Again | {REQ}", at(13)))
    chore = _task(TASK, IN, "Chore", "no identifier here")
    fake = FakeTodoist(world=world_with(chore, comments=notes), page_size=1)
    now = [0.0]
    serve = fake.handler

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/comments") and request.url.params.get("cursor"):
            now[0] += 100.0  # the second comment page comes back past the deadline
        return serve(request)

    fake.handler = handler  # type: ignore[method-assign]
    result = todoist.ADAPTER.search(context(fake, deadline=10.0, clock=lambda: now[0]), REQ)
    assert [o.native_id for o in result.objects] == ["6Jf8K0001aaaaaa"]
    assert result.partial and result.stopped_by == "deadline"


def unreadable(w: World, *comment_ids: str) -> None:
    """Fetching these comments one by one fails; listings still work."""
    serve = w.todoist.handler
    paths = {f"/api/v1/comments/{c}" for c in comment_ids}
    w.services = dataclasses.replace(
        w.services,
        transport=httpx.MockTransport(
            lambda r: httpx.Response(500) if r.url.path in paths else serve(r)
        ),
    )


def test_no_next_action_is_claimed_when_a_newer_comment_could_not_be_read(tmp_path):
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"Note | {REQ} | no handoff lines here", at(12)),
        comment(2, f"Update | {REQ}\nNext action: run the update.", at(13)),
    )
    unreadable(w, "6Jf8K0002aaaaaa")
    packet = assemble(w, work_id)["packet"]
    assert "none stated" not in packet
    line = next(x for x in packet.splitlines() if x.startswith("Next action:"))
    assert "could not be read" in line


def test_an_older_next_action_says_a_newer_comment_could_not_be_read(tmp_path):
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"Update | {REQ}\nNext action: review PR 13.", at(12)),
        comment(2, f"Update | {REQ}\nNext action: run the update.", at(13)),
    )
    unreadable(w, "6Jf8K0002aaaaaa")
    packet = assemble(w, work_id)["packet"]
    line = next(x for x in packet.splitlines() if x.startswith("Next action:"))
    assert '"review PR 13"' in line and "2026-12-12" in line
    assert "a newer comment could not be read" in line


def test_a_search_cut_only_by_the_comment_limit_counts_as_a_good_read(tmp_path):
    from bosworth.adapters.todoist import MAX_COMMENTS_PER_TASK

    notes = tuple(
        comment(n, f"Handoff {n} | {REQ}", at(1 + n // 24, n % 24))
        for n in range(MAX_COMMENTS_PER_TASK + 5)
    )
    w = World(tmp_path, world_with(brief(), comments=notes))
    clock = Clock(w, cost=0.0)
    todoist = w.registry.actor("todoist")
    with resolver._Sources(w.conn, w.scope, w.services) as sources:
        assert sources.search(todoist, REQ)
        assert sources.status["todoist"] == "partial"
        clock.t = 1000.0  # past the deadline
        assert sources.search(todoist, RESP) == ()
        assert sources.status["todoist"] == "partial"  # not failed: it was read


def test_the_cap_marks_the_source_whose_evidence_was_dropped(tmp_path):
    # A brief, the most comments the trail keeps, and 20 linked PRs: 51 artifacts.
    # One PR takes the oldest comment's place, so Todoist left evidence out; GitHub
    # did not.
    w, work_id = _many_prs_world(tmp_path, resolver.MAX_COMMENTS, 20)
    trail = w.trail(work_id, refresh="always")
    assert trail["sources"]["github"] == "ok"
    assert trail["sources"]["todoist"] == "partial"
    assert sum(1 for n in by_native(trail) if n.startswith(f"{REPO}#1")) == 20


def test_the_cap_explanation_is_kept_with_the_resolution(tmp_path):
    w, work_id = _many_prs_world(tmp_path, 0, resolver.MAX_ARTIFACTS + 5)
    live = w.trail(work_id, refresh="always")
    assert [m for m in live["missing"] if "artifact limit" in str(m["reason"])]
    cached = w.trail(work_id, refresh="never")
    caps = [m for m in cached["missing"] if "artifact limit" in str(m["reason"])]
    assert len(caps) == 1 and caps[0]["expected"].endswith("more artifact(s)")
    assert cached["complete"] is False
