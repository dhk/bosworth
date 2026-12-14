"""Packet fixes, PR B (resume packet fix spec, 2026-12-13): changes 2, 4, 5 and 6.

2. Quote short excerpts from the five newest coordination comments, read when the
   packet is built and never stored.
4. Order by time: needs-you and changed first, then newest first.
5. Give the reason for each source that is not ok.
6. Cite each URL once, and tell comments on one task apart by date.
"""

from __future__ import annotations

import pytest

from bosworth import assembler
from bosworth.actors.contract import SourceError
from bosworth.actors.egress import EgressFailed
from tests._todoist import FakeTodoist, context
from tests.test_assembler import assemble
from tests.test_packet_fixes import TASK, at, comment, next_action_world, todoist_fails
from tests.test_resolver import REPO, REQ, World, brief, pull_request, world_with


def lines_of(packet: str, section: str) -> list[str]:
    """The lines under a packet heading, up to the next blank line."""
    lines = packet.splitlines()
    start = lines.index(section) + 1
    end = lines.index("", start)
    return lines[start:end]


# --- change 2: excerpts ---------------------------------------------------------------


def test_the_newest_comments_are_quoted_up_to_200_characters(tmp_path):
    long = "x" * 250
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"Oldest | {REQ} | the oldest words", at(1)),
        *(comment(n, f"Update {n} | {REQ} | words of note {n}", at(n)) for n in range(2, 6)),
        comment(6, f"Newest | {REQ} | {long}", at(6)),
    )
    packet = assemble(w, work_id, budget_tokens=8000)["packet"]
    trail = "\n".join(lines_of(packet, "Trail:"))
    for n in range(2, 6):
        assert f"words of note {n}" in trail
    assert "the oldest words" not in packet  # only the five newest are read
    [oldest] = [x for x in trail.splitlines() if "2026-12-01" in x]
    assert '"' not in oldest  # named by its date, with no excerpt
    [newest] = [x for x in trail.splitlines() if "Newest" in x]
    quoted = newest.split('"')[1]
    assert len(quoted) == 200 and quoted.endswith("…")


def test_excerpts_are_never_stored_or_journaled(tmp_path):
    w, work_id = next_action_world(
        tmp_path, comment(1, f"Update | {REQ} | a quokka was here", at(13))
    )
    assert "a quokka was here" in assemble(w, work_id)["packet"]
    dump = "\n".join(w.conn.iterdump())
    assert "quokka" not in dump


def test_no_excerpt_is_shown_when_the_comment_cannot_be_read(tmp_path):
    w, work_id = next_action_world(tmp_path, comment(1, f"Update | {REQ} | readable", at(13)))
    w.trail(work_id, refresh="always")
    todoist_fails(w)
    packet = assemble(w, work_id)["packet"]
    assert "readable" not in packet


# --- change 4: time order -------------------------------------------------------------


@pytest.mark.parametrize("order", [(1, 2, 3), (3, 1, 2), (2, 3, 1)])
def test_comments_come_back_newest_first_at_any_id_order(tmp_path, order):
    words = {1: "alpha", 2: "bravo", 3: "charlie"}
    notes = tuple(comment(n, f"Note | {REQ} | {words[n]}", at(10 + n)) for n in order)
    w, work_id = next_action_world(tmp_path, *notes)
    trail = lines_of(assemble(w, work_id, budget_tokens=8000)["packet"], "Trail:")
    seen = [word for line in trail for word in ("charlie", "bravo", "alpha") if word in line]
    assert seen == ["charlie", "bravo", "alpha"]


def test_the_budget_drops_the_oldest_comment_first(tmp_path):
    notes = tuple(
        comment(n, f"Note {n} | {REQ} | {'w' * 150} tag{n}", at(1 + n)) for n in range(1, 10)
    )
    w, work_id = next_action_world(tmp_path, *notes)
    result = assemble(w, work_id, budget_tokens=assembler.MIN_BUDGET)
    reasons = {e["artifact_id"]: e["reason"] for e in result["excluded"]}
    trail = w.trail(work_id, refresh="never")
    ids = {a["native_id"]: a["artifact_id"] for a in trail["artifacts"]}
    oldest, newest = ids["6Jf8K0001aaaaaa"], ids["6Jf8K0009aaaaaa"]
    assert reasons.get(oldest) == "budget"
    assert newest not in reasons


# --- change 5: reasons for sources that are not ok -------------------------------------


@pytest.mark.parametrize(
    ("raise_", "status", "reason", "words"),
    [
        (EgressFailed("deadline"), "failed", "deadline", "ran out of time"),
        (EgressFailed("rate_limited"), "rate_limited", "rate_limited", "rate limited"),
        (EgressFailed("network"), "failed", "network", "network error"),
        (EgressFailed("timeout"), "failed", "timeout", "timed out"),
        (SourceError("http_error"), "failed", "http_error", "HTTP error"),
        (SourceError("rate_limited"), "rate_limited", "rate_limited", "rate limited"),
        (SourceError("unexpected"), "failed", "unexpected", "unexpected answer"),
        (RuntimeError("bug"), "failed", "internal", "internal error"),
    ],
)
def test_each_failed_source_says_why(tmp_path, raise_, status, reason, words):
    w = World(tmp_path, world_with(brief()), github=(pull_request(),))
    work_id = w.work_for(REQ)

    def fails(*_a, **_k):
        raise raise_

    w.github.search = fails  # type: ignore[method-assign]
    w.github.fetch = fails  # type: ignore[method-assign]
    # The packet's own (first, live) read names the reason...
    line = next(x for x in assemble(w, work_id)["packet"].splitlines() if "GitHub is" in x)
    assert words in line
    # ...and so does the trail on a live refresh.
    trail = w.trail(work_id, refresh="always")
    assert trail["sources"]["github"] == status
    assert trail["source_reasons"]["github"] == reason


def test_a_source_that_is_ok_gives_no_reason(tmp_path):
    w = World(tmp_path, world_with(brief()), github=(pull_request(),))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert trail["sources"] == {"drive": "ok", "github": "ok", "todoist": "ok"}
    assert trail["source_reasons"] == {}


def test_a_partial_answer_says_why(tmp_path):
    # More matching comments than Todoist's search keeps: partial, with that reason.
    from bosworth.adapters.todoist import MAX_COMMENTS_PER_TASK

    notes = tuple(
        comment(n, f"Note {n} | {REQ}", at(1 + n // 24, n % 24))
        for n in range(MAX_COMMENTS_PER_TASK + 3)
    )
    w = World(tmp_path, world_with(brief(), comments=notes))
    trail = w.trail(w.work_for(REQ), refresh="always")
    assert trail["sources"]["todoist"] == "partial"
    assert trail["source_reasons"]["todoist"] in ("result_limit", "artifact_limit")


@pytest.mark.parametrize(("status", "reason"), [(400, "http_error"), (429, "rate_limited")])
def test_todoist_names_http_errors_and_rate_limits(status, reason):
    from bosworth.adapters import todoist

    with pytest.raises((SourceError, EgressFailed)) as exc:
        todoist.ADAPTER.fetch(context(FakeTodoist(status=status)), "task", TASK)
    assert exc.value.reason == reason


def test_github_names_http_errors_and_rate_limits():
    from bosworth.actors.egress import EgressResponse
    from bosworth.adapters import github

    limited = EgressResponse(403, {"x-ratelimit-remaining": "0"}, b"")
    assert github._status_error(limited).reason == "rate_limited"
    assert github._status_error(EgressResponse(500, {}, b"")).reason == "http_error"
    assert github._status_error(EgressResponse(404, {}, b"")).reason == "not_found"


# --- change 6: each URL once ----------------------------------------------------------


def test_each_url_is_cited_once_and_comments_are_told_apart_by_date(tmp_path):
    w, work_id = next_action_world(
        tmp_path,
        comment(1, f"First | {REQ}", at(11, 8)),
        comment(2, f"Second | {REQ}", at(12, 9)),
        comment(3, f"Third | {REQ}", at(13, 10)),
    )
    result = assemble(w, work_id, budget_tokens=8000)
    packet = result["packet"]
    sources = lines_of(packet + "\n", "Sources:")
    urls = [s.split(" ", 1)[1] for s in sources]
    assert len(urls) == len(set(urls))
    numbers = [int(s[1 : s.index("]")]) for s in sources]
    assert numbers == list(range(1, len(numbers) + 1))
    trail = lines_of(packet, "Trail:")
    comments = [x for x in trail if " comment " in x]
    assert len(comments) == 3
    assert len({x[: x.index("]") + 1] for x in comments}) == 1  # one citation: the task
    for day in ("2026-12-11 08:00", "2026-12-12 09:00", "2026-12-13 10:00"):
        assert sum(day in x for x in comments) == 1
    # every citation in the packet points at a listed source
    cited = {int(t.split("]")[0]) for t in packet.split("[")[1:] if t.split("]")[0].isdigit()}
    assert cited <= set(numbers)


def test_the_next_action_cites_its_comments_url(tmp_path):
    w, work_id = next_action_world(
        tmp_path, comment(1, f"Update | {REQ}\nNext action: run the update.", at(13))
    )
    result = assemble(w, work_id)
    packet = result["packet"]
    line = next(x for x in packet.splitlines() if x.startswith("Next action:"))
    number = int(line.split("[")[1].split("]")[0])
    sources = dict(
        (int(s[1 : s.index("]")]), s.split(" ", 1)[1]) for s in lines_of(packet + "\n", "Sources:")
    )
    assert sources[number] == f"https://app.todoist.com/app/task/{TASK}"


def test_the_trail_reads_a_github_time(tmp_path):
    # Each kind that has a time in its manifest orders by it.
    from bosworth.actors.registry import load_registry

    registry = load_registry()
    assert registry.actor("github").manifest.times == {
        "pull_request": "created_at",
        "issue": "created_at",
    }
    assert registry.actor("todoist").manifest.times["comment"] == "posted_at"
    assert registry.actor("drive").manifest.times == {
        "file": "modified_time",
        "folder": "modified_time",
    }


@pytest.mark.parametrize("order", [(31, 32, 33), (33, 31, 32), (32, 33, 31)])
def test_pull_requests_come_back_newest_first(tmp_path, order):
    # PRs 31 to 33, opened a day apart, listed newest first whatever order GitHub gave.
    from dataclasses import replace

    def opened(n: int):
        pr = pull_request(n)
        return replace(pr, state=dict(pr.state, created_at=f"2026-12-{n - 20:02d}T09:00:00Z"))

    task = brief()
    task["description"] += " " + " ".join(f"https://github.com/{REPO}/pull/{n}" for n in order)
    w = World(tmp_path, world_with(task), github=tuple(opened(n) for n in order))
    packet = assemble(w, w.work_for(REQ), budget_tokens=8000)["packet"]
    prs = [x for x in lines_of(packet, "Trail:") if "GitHub pull_request" in x]
    assert [x.split("of 2026-12-")[1][:2] for x in prs] == ["13", "12", "11"]
    assert all("created_at" not in x for x in prs)  # the date is shown once, as "of"


def test_times_in_different_formats_order_by_the_instant(tmp_path):
    # Copilot on PR 36: "…10:00:00.500000Z" is newer than "…10:00:00Z", though it sorts
    # lower as text. Order by the parsed instant; an unreadable time counts as undated.
    from bosworth.assembler import _instant

    assert _instant("2026-12-13T10:00:00.500000Z") > _instant("2026-12-13T10:00:00Z")
    assert _instant("2026-12-13T02:00:01-08:00") > _instant("2026-12-13T10:00:00Z")
    assert _instant("2026-12-13T10:00:00") is None  # no zone
    assert _instant("soon") is None and _instant("") is None
    from bosworth.assembler import _utc_minute

    assert _utc_minute("2026-12-13T02:00:01-08:00") == "2026-12-13 10:00"  # shown in UTC


def test_a_reconnect_status_carries_no_older_reason():
    # Copilot on PR 36: an http_error then an unauthorized read is needs_reauth, alone.
    from bosworth.resolver import _Sources

    sources = _Sources.__new__(_Sources)
    sources.status, sources.reasons, sources.read_ok = {}, {}, set()
    sources._source_error("github", "http_error")
    assert sources.reason("github", "failed") == "http_error"
    sources._source_error("github", "unauthorized")
    assert sources.status["github"] == "needs_reauth"
    assert "github" not in sources.reasons
