"""``list_capabilities`` and ``get_connection_status`` over MCP, plus AT-D9, AT-D10,
AT-D13 and AT-D16 (design §7.4, §7.5, §15 Gate D)."""

from __future__ import annotations

import ast
import logging
import shutil
from pathlib import Path

import pytest

import bosworth
from bosworth.actors.contract import OutsidePack
from bosworth.actors.registry import MANIFEST_ROOT, load_registry
from bosworth.audit import MemoryAuditSink
from bosworth.capabilities import adapter_context
from bosworth.policy import CONTEXT_ASSEMBLE, Principal, authorize
from bosworth.store import connections as store
from bosworth.store.db import connect as db_connect
from bosworth.store.repository import SqliteMembershipStore
from bosworth.vault import Secret, Vault, load_key
from tests._actors import (
    OTHER,
    OWNER,
    FakeAdapter,
    build_tool_world,
    call_tool,
    canary_github_token,
    fake_adapters,
    rpc,
    tool_error,
)
from tests._issuer import ISSUER, FakeClock, LocalTestIssuer

SRC = Path(bosworth.__file__).resolve().parent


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


def enable(world, tenant, allow=None):
    conn, scope = world.admin(tenant)
    try:
        registry = world.registry
        store.enable_pack(conn, scope, registry, registry.pack("agent-coordination"), allow or {})
    finally:
        conn.close()


def connect(world, tenant, actor="todoist", value="tok-1"):
    conn, scope = world.admin(tenant)
    try:
        vault = Vault(load_key(world.key_path))
        connection, _ = store.connect_source(
            conn, scope, vault, world.registry, actor_id=actor, secret=Secret(value)
        )
        return connection.connection_id
    finally:
        conn.close()


def caps(world, token, **args) -> dict[str, str]:
    result = call_tool(world.client, token, "list_capabilities", args)
    assert tool_error(result) is None, result
    return {c["provider"]: c["status"] for c in result["structuredContent"]["capabilities"]}


def statuses(world, token, **args) -> list[dict]:
    result = call_tool(world.client, token, "get_connection_status", args)
    assert tool_error(result) is None, result
    return result["structuredContent"]["connections"]


# --- the tools --------------------------------------------------------------------


def test_tools_are_listed_read_only(tw, issuer):
    tools = rpc(tw.client, issuer.token(), "tools/list")["result"]["tools"]
    assert {t["name"] for t in tools} == {
        "list_capabilities",
        "get_connection_status",
        "find_work",
        "get_work_trail",
        "assemble_context",
    }
    for tool in tools:
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": True}


def test_no_tools_without_a_database(issuer, clock):
    from tests.test_auth import make_client

    with make_client(issuer, clock) as client:
        assert rpc(client, issuer.token(), "tools/list")["result"]["tools"] == []


def test_capability_status_follows_pack_and_connection(tw, issuer):
    token = issuer.token()
    assert set(caps(tw, token).values()) == {"blocked_by_approval"}
    enable(tw, tw.tenant_a, {"todoist": ["proj1"]})
    assert caps(tw, token) == {
        "drive": "awaiting_setup",
        "github": "awaiting_setup",
        "todoist": "awaiting_setup",
    }
    connect(tw, tw.tenant_a)
    statuses(tw, token)  # runs the live check
    assert caps(tw, token)["todoist"] == "available"
    tw.recorder.status = 401
    tw.client.app.state.services.now = lambda: _later(10)
    statuses(tw, token)
    assert caps(tw, token)["todoist"] == "needs_reauth"


def _later(minutes: int):
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) + timedelta(minutes=minutes)


def test_shipped_actors_without_adapters_are_unavailable(tmp_path, issuer, clock):
    world = build_tool_world(tmp_path, issuer, clock, registry=load_registry(adapters={}))
    with world.client:
        enable(world, world.tenant_a)
        connect(world, world.tenant_a)
        assert set(caps(world, issuer.token()).values()) == {"unavailable"}
        [todoist] = [c for c in statuses(world, issuer.token()) if c["provider"] == "todoist"]
        assert todoist["status"] == "error" and "does not include" in todoist["next_step"]
        assert world.recorder.requests == []


def test_intent_filters_by_keyword(tw, issuer):
    assert set(caps(tw, issuer.token(), intent="pull request checks")) == {"github"}
    assert set(caps(tw, issuer.token(), intent="tasks")) == {"todoist"}
    assert caps(tw, issuer.token(), intent="spreadsheet calendar") == {}


@pytest.mark.parametrize(
    ("args", "field"), [({"intent": "x" * 201}, "intent"), ({"intent": "a\x00b"}, "intent")]
)
def test_bad_input_is_invalid_argument(tw, issuer, args, field):
    result = call_tool(tw.client, issuer.token(), "list_capabilities", args)
    assert tool_error(result).endswith(f"invalid_argument: {field}")


def test_connection_status_reports_check_results(tw, issuer):
    enable(tw, tw.tenant_a)
    connection_id = connect(tw, tw.tenant_a)
    rows = {c["provider"]: c for c in statuses(tw, issuer.token())}
    assert rows["todoist"]["connection_id"] == connection_id
    assert rows["todoist"]["status"] == "connected"
    assert rows["todoist"]["last_ok_at"] is not None
    assert rows["github"] == {
        "connection_id": None,
        "provider": "github",
        "status": "not_configured",
        "last_checked_at": None,
        "last_ok_at": None,
        "scopes": rows["github"]["scopes"],
        "next_step": tw.registry.actor("github").manifest.credential.setup,
    }
    # checked again only after five minutes
    statuses(tw, issuer.token())
    assert len(tw.recorder.requests) == 1


def test_expiring_connection_shows_the_reconnect_step(tmp_path, issuer, clock):
    soon = _later(60 * 24 * 3).strftime("%Y-%m-%dT%H:%M:%SZ")
    registry = load_registry(adapters=fake_adapters(expires_at=soon))
    world = build_tool_world(tmp_path, issuer, clock, registry=registry)
    with world.client:
        enable(world, world.tenant_a)
        connect(world, world.tenant_a)
        [row] = statuses(world, issuer.token(), connection_id=_only_id(world))
        assert row["status"] == "expiring" and row["expires_at"] == soon
        assert row["next_step"] == registry.actor("todoist").manifest.credential.reconnect


def _only_id(world) -> str:
    conn = db_connect(world.db_path)
    try:
        return conn.execute("SELECT connection_id FROM connections").fetchone()[0]
    finally:
        conn.close()


def test_unknown_and_other_tenant_connection_ids_read_the_same(tw, issuer):
    enable(tw, tw.tenant_a)
    theirs = connect(tw, tw.tenant_a)
    other = issuer.token(sub=OTHER)
    absent = call_tool(tw.client, other, "get_connection_status", {"connection_id": "cn_nope"})
    foreign = call_tool(tw.client, other, "get_connection_status", {"connection_id": theirs})
    assert absent == foreign
    assert tool_error(foreign).endswith("access denied")
    assert tw.recorder.requests == []  # the other tenant's credential was never used


def test_non_member_is_denied(tw, issuer):
    stranger = issuer.token(sub="user_stranger")
    for name in ("list_capabilities", "get_connection_status"):
        assert tool_error(call_tool(tw.client, stranger, name)).endswith("access denied")


def test_tenant_id_for_another_tenant_is_denied(tw, issuer):
    result = call_tool(tw.client, issuer.token(), "list_capabilities", {"tenant_id": tw.tenant_b})
    assert tool_error(result).endswith("access denied")


def test_internal_failure_returns_a_correlation_id_only(tw, issuer, caplog):
    tw.client.app.state.services.registry = None  # any attribute access fails
    with caplog.at_level(logging.ERROR):
        result = call_tool(tw.client, issuer.token(), "list_capabilities")
    text = tool_error(result)
    assert "internal_error: req_" in text and "detail" not in text and "NoneType" not in text
    correlation = text.rsplit("internal_error: ", 1)[1]
    assert correlation in caplog.text


# --- AT-D9: canary credential and token -------------------------------------------


def test_at_d9_canary_credential_and_token_never_leak(tmp_path, issuer, clock, caplog):
    canary = canary_github_token()
    registry = load_registry(adapters=fake_adapters(raise_with_secret=True))
    world = build_tool_world(tmp_path, issuer, clock, registry=registry)
    token = issuer.token()
    outputs: list[str] = []
    with world.client, caplog.at_level(logging.DEBUG):
        enable(world, world.tenant_a, {"todoist": ["proj1"]})
        connect(world, world.tenant_a, value=canary)
        for name in ("list_capabilities", "get_connection_status"):
            outputs.append(str(call_tool(world.client, token, name)))
        outputs.append(str(call_tool(world.client, token, "get_connection_status", {"x": 1})))
    # The adapter did use the credential, and its error carried it into a log call.
    assert canary in world.recorder.dump()
    assert "check failed" in caplog.text
    conn = db_connect(world.db_path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        dump = "\n".join(
            line for line in conn.iterdump() if not line.startswith('INSERT INTO "credentials"')
        )
    finally:
        conn.close()
    files = b"".join(p.read_bytes() for p in tmp_path.glob("bosworth.db*"))
    for secret in (canary, token):
        assert secret not in caplog.text
        assert secret not in dump
        assert secret.encode() not in files
        assert all(secret not in out for out in outputs)


# --- AT-D10: inbound token passthrough -----------------------------------------


def test_at_d10_inbound_token_is_never_sent_to_a_source(tw, issuer):
    enable(tw, tw.tenant_a)
    connect(tw, tw.tenant_a, value="source-credential")
    inbound = issuer.token()
    statuses(tw, inbound)
    recorded = tw.recorder.dump()
    assert tw.recorder.requests, "the check should have called the source"
    assert "source-credential" in recorded  # the recorder sees what was sent
    assert inbound not in recorded
    assert inbound.split(".")[2] not in recorded  # not even the signature
    for request in tw.recorder.requests:
        assert request.url.host in tw.registry.egress_hosts


# --- AT-D13: a fourth actor plugs in with no core change -------------------------

FOURTH = """\
schema: 1
id: notebook
name: Notebook
version: 1
egress_hosts: [api.notebook.example]
operations: [check, search, fetch]
allowlist: {kind: notebooks, description: Notebook IDs., pattern: '^nb_[0-9]{1,9}$'}
credential:
  {type: test, scopes: [read], setup: Paste a notebook token., reconnect: Paste a new one.}
recognises:
  identifiers:
    - {name: page_id, pattern: '^pg_[0-9]{1,9}$', object: page}
  links:
    - {host: notebook.example, path: '^/p/[0-9]{1,9}$', object: page}
objects:
  page: {states: [archived, owner]}
search: {identifiers: [request_uuid], free_text: true, max_results: 10}
links_out: {page: [body]}
interventions:
  - {kind: page_waits_on_owner, object: page, when: {archived: false}, evidence: [owner]}
capabilities:
  - {id: notebook.read, description: Read pages in allowed notebooks., operations: [read],
     risk: low, approval: none}
"""

FOURTH_PACK = """\
schema: 1
id: notebook-work
name: Notebook work
description: Work kept in notebooks.
actors: [notebook]
"""


def test_at_d13_fake_fourth_actor_plugs_in(tmp_path, issuer, clock):
    root = tmp_path / "manifests"
    shutil.copytree(MANIFEST_ROOT, root, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    (root / "actors" / "notebook.yaml").write_text(FOURTH)
    (root / "packs" / "notebook-work.yaml").write_text(FOURTH_PACK)
    adapters = fake_adapters(root)
    registry = load_registry(root, adapters=adapters)
    assert isinstance(adapters["notebook"], FakeAdapter)
    world = build_tool_world(tmp_path, issuer, clock, registry=registry)
    with world.client:
        conn, scope = world.admin(world.tenant_a)
        store.enable_pack(
            conn, scope, registry, registry.pack("notebook-work"), {"notebook": ["nb_1"]}
        )
        conn.close()
        connect(world, world.tenant_a, actor="notebook")
        token = issuer.token()
        assert caps(world, token, intent="notebook pages")["notebook"] == "awaiting_setup"
        [row] = [c for c in statuses(world, token) if c["provider"] == "notebook"]
        assert row["status"] == "connected"
        assert caps(world, token)["notebook"] == "available"
        assert {r.url.host for r in world.recorder.requests} == {"api.notebook.example"}


def _string_constants(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        and id(node) not in docstrings
    }  # fmt: skip


def test_at_d13_core_code_names_no_provider():
    """The core reads manifests; only manifests and adapters may name a provider."""
    registry = load_registry(adapters={})
    names = set(registry.actors) | {a.manifest.name.lower() for a in registry.actors.values()}
    hosts = registry.egress_hosts
    offenders = []
    for path in SRC.rglob("*.py"):
        if {"manifests", "adapters"} & set(path.relative_to(SRC).parts):
            continue
        for value in _string_constants(path):
            if value.lower() in names or any(h in value for h in hosts):
                offenders.append(f"{path.relative_to(SRC)}: {value!r}")
    assert offenders == []


# --- AT-D16: objects outside the pack are not fetched ------------------------------


def test_at_d16_outside_pack_object_is_not_fetched(tw, issuer):
    enable(tw, tw.tenant_a, {"todoist": ["projIn"]})
    connect(tw, tw.tenant_a)
    services = tw.client.app.state.services
    conn = db_connect(tw.db_path)
    try:
        scope = authorize(
            principal=Principal(ISSUER, OWNER),
            tenant_id=tw.tenant_a,
            operation=CONTEXT_ASSEMBLE,
            trusted_issuer=ISSUER,
            store=SqliteMembershipStore(conn),
            audit=MemoryAuditSink(),
        )
        actor = services.registry.actor("todoist")
        allowlist = store.enabled_actors(conn, scope, services.registry)["todoist"]
        connection = store.active_connection(conn, scope, "todoist")
        link = "https://app.todoist.com/app/project/projOut"
        with adapter_context(
            conn, scope, services, actor, connection, allowlist, services.monotonic() + 25
        ) as ctx:
            assert actor.adapter.fetch(ctx, "project", "projIn") == "projIn"
            with pytest.raises(OutsidePack) as exc:
                actor.adapter.fetch(ctx, "project", "projOut", link=link)
    finally:
        conn.close()
    assert str(exc.value) == "outside_pack: todoist projects"
    assert exc.value.link == link
    urls = [str(r.url) for r in tw.recorder.requests]
    assert any(u.endswith("/objects/projIn") for u in urls)
    assert not any("projOut" in u for u in urls)


def test_at_d16_adapters_hold_no_allowlist():
    """Code scan: adapter modules define nothing allowlist-like (design §12.1)."""
    adapters_dir = SRC / "adapters"
    offenders = []
    for path in adapters_dir.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            targets = []
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name | ast.Attribute):
                        label = name.id if isinstance(name, ast.Name) else name.attr
                        if "allow" in label.lower():
                            offenders.append(f"{path.name}: {label}")
    assert offenders == []
