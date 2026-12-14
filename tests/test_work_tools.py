"""``find_work`` and ``get_work_trail`` over MCP: argument checks, tenant isolation
and the shape of a trail (design §7.1, §7.2, §7.6). The resolver itself is tested in
``test_resolver.py``."""

from __future__ import annotations

import pytest

from bosworth.store import repository
from tests._actors import OTHER, build_tool_world, call_tool, tool_error
from tests._issuer import FakeClock, LocalTestIssuer

REQ = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def issuer(clock):
    return LocalTestIssuer(clock)


@pytest.fixture
def tw(tmp_path, issuer, clock):
    world = build_tool_world(tmp_path, issuer, clock)
    with world.client:
        yield world


def seed(world, tenant_id: str) -> str:
    conn, scope = world.admin(tenant_id)
    try:
        item = repository.create_work(
            conn, scope, title="Resolver research", identifiers=[("request_uuid", REQ)]
        )
        return item.work_id
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("args", "field"),
    [
        ({"query": ""}, "query"),
        ({"query": "   "}, "query"),
        ({"query": "x" * 501}, "query"),
        ({"query": "a\x00b"}, "query"),
        ({"query": REQ, "limit": 0}, "limit"),
        ({"query": REQ, "limit": 21}, "limit"),
    ],
)
def test_find_work_rejects_bad_input(tw, issuer, args, field):
    result = call_tool(tw.client, issuer.token(), "find_work", args)
    assert tool_error(result).endswith(f"invalid_argument: {field}")


@pytest.mark.parametrize(
    ("args", "field"),
    [
        ({"work_id": ""}, "work_id"),
        ({"work_id": "w" * 65}, "work_id"),
        ({"work_id": "wk_1", "refresh": "sometimes"}, "refresh"),
    ],
)
def test_get_work_trail_rejects_bad_input(tw, issuer, args, field):
    result = call_tool(tw.client, issuer.token(), "get_work_trail", args)
    assert tool_error(result).endswith(f"invalid_argument: {field}")


@pytest.mark.parametrize(
    ("args", "field"),
    [
        ({"work_id": ""}, "work_id"),
        ({"work_id": "w" * 65}, "work_id"),
        ({"work_id": "wk_1", "purpose": "summary"}, "purpose"),
        ({"work_id": "wk_1", "budget_tokens": 499}, "budget_tokens"),
        ({"work_id": "wk_1", "budget_tokens": 8001}, "budget_tokens"),
        ({"work_id": "wk_1", "budget_tokens": True}, "budget_tokens"),
    ],
)
def test_assemble_context_rejects_bad_input(tw, issuer, args, field):
    result = call_tool(tw.client, issuer.token(), "assemble_context", args)
    assert tool_error(result).endswith(f"invalid_argument: {field}")


def test_assemble_context_returns_a_packet(tw, issuer):
    work_id = seed(tw, tw.tenant_a)
    result = call_tool(tw.client, issuer.token(), "assemble_context", {"work_id": work_id})
    assert tool_error(result) is None, result
    packet = result["structuredContent"]
    assert packet["packet"].startswith("Bosworth context packet for resume")
    assert packet["manifest_id"].startswith("ev_")
    assert packet["token_estimate"] <= 2000


def test_assemble_context_on_unknown_or_other_tenant_work_reads_the_same(tw, issuer):
    theirs = seed(tw, tw.tenant_a)
    other = issuer.token(sub=OTHER)
    absent = call_tool(tw.client, other, "assemble_context", {"work_id": "wk_nope"})
    foreign = call_tool(tw.client, other, "assemble_context", {"work_id": theirs})
    assert tool_error(absent).endswith("access denied")
    assert tool_error(foreign).endswith("access denied")


def test_find_work_returns_seeded_work(tw, issuer):
    work_id = seed(tw, tw.tenant_a)
    result = call_tool(tw.client, issuer.token(), "find_work", {"query": f"status of {REQ}?"})
    assert tool_error(result) is None, result
    [candidate] = result["structuredContent"]["candidates"]
    assert candidate["work_id"] == work_id
    assert candidate["match"] == "exact_identifier"


def test_get_work_trail_returns_the_trail(tw, issuer):
    work_id = seed(tw, tw.tenant_a)
    result = call_tool(
        tw.client, issuer.token(), "get_work_trail", {"work_id": work_id, "refresh": "never"}
    )
    assert tool_error(result) is None, result
    trail = result["structuredContent"]
    assert trail["work_id"] == work_id and trail["artifacts"] == []
    assert trail["complete"] is False
    assert tw.recorder.requests == []


def test_unknown_and_other_tenant_work_read_the_same(tw, issuer):
    theirs = seed(tw, tw.tenant_a)
    other = issuer.token(sub=OTHER)
    absent = call_tool(tw.client, other, "get_work_trail", {"work_id": "wk_nope"})
    foreign = call_tool(tw.client, other, "get_work_trail", {"work_id": theirs})
    assert tool_error(absent).endswith("access denied")
    assert tool_error(foreign).endswith("access denied")
    found = call_tool(tw.client, other, "find_work", {"query": REQ})
    assert found["structuredContent"]["candidates"] == []


def test_non_member_is_denied(tw, issuer):
    stranger = issuer.token(sub="user_stranger")
    for name, args in (("find_work", {"query": REQ}), ("get_work_trail", {"work_id": "wk_1"})):
        assert tool_error(call_tool(tw.client, stranger, name, args)).endswith("access denied")
