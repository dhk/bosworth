"""Connections, sealed credentials and pack enablement in the store (design §6, §12.1)."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest

from bosworth.actors.contract import CheckResult
from bosworth.actors.registry import load_registry
from bosworth.policy import CAPABILITIES_READ, CONNECTIONS_READ
from bosworth.store import connections as store
from bosworth.store.connections import Connection
from bosworth.vault import Secret, Vault
from tests._store import ALICE, BOB


@pytest.fixture
def registry():
    return load_registry(adapters={})


@pytest.fixture
def vault():
    return Vault(os.urandom(32))


def connect(world, vault, registry, tenant, actor="todoist", value="tok-1"):
    return store.connect_source(
        world.conn, world.admin(tenant), vault, registry, actor_id=actor, secret=Secret(value)
    )


def test_connect_stores_only_ciphertext(world, vault, registry):
    connection, replaced = connect(world, vault, registry, world.tenant_a, value="plain-tok")
    assert not replaced and connection.status == "unchecked"
    row = world.conn.execute("SELECT ciphertext FROM credentials").fetchone()
    assert b"plain-tok" not in bytes(row["ciphertext"])
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    opened = store.open_credential(world.conn, scope, vault, connection.connection_id)
    assert opened is not None and opened.reveal() == "plain-tok"


def test_reconnect_replaces_the_credential_in_place(world, vault, registry):
    first, _ = connect(world, vault, registry, world.tenant_a, value="old")
    second, replaced = connect(world, vault, registry, world.tenant_a, value="new")
    assert replaced and second.connection_id == first.connection_id
    assert world.conn.execute("SELECT count(*) FROM credentials").fetchone()[0] == 1
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    assert store.open_credential(world.conn, scope, vault, first.connection_id).reveal() == "new"


def test_disconnect_deletes_the_credential(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    assert store.disconnect_source(
        world.conn, world.admin(world.tenant_a), connection.connection_id
    )
    assert world.conn.execute("SELECT count(*) FROM credentials").fetchone()[0] == 0
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    found = store.get_connection(world.conn, scope, connection.connection_id)
    assert found.status == "revoked" and found.visible_status(datetime.now(UTC)) == "revoked"
    assert store.open_credential(world.conn, scope, vault, connection.connection_id) is None
    assert not store.disconnect_source(
        world.conn, world.admin(world.tenant_a), connection.connection_id
    )


def test_other_tenants_connection_reads_as_absent(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    bob = world.authorize(BOB, world.tenant_b, CONNECTIONS_READ)
    assert store.get_connection(world.conn, bob, connection.connection_id) is None
    assert store.list_connections(world.conn, bob) == []
    assert store.open_credential(world.conn, bob, vault, connection.connection_id) is None
    assert not store.disconnect_source(
        world.conn, world.admin(world.tenant_b), connection.connection_id
    )


def test_capabilities_scope_cannot_open_credentials(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    with pytest.raises(PermissionError):
        store.open_credential(world.conn, scope, vault, connection.connection_id)


def test_only_the_operator_can_connect(world, vault, registry):
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    with pytest.raises(PermissionError):
        store.connect_source(
            world.conn, scope, vault, registry, actor_id="todoist", secret=Secret("x")
        )


def test_record_check_updates_and_journals_changes(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    before = world.conn.execute("SELECT count(*) FROM journal_events").fetchone()[0]
    updated = store.record_check(
        world.conn, scope, connection.connection_id, CheckResult("ok", account_boundary="acct_9")
    )
    assert updated.status == "ok" and updated.account_boundary == "acct_9"
    assert updated.last_ok_at == updated.last_checked_at
    store.record_check(world.conn, scope, connection.connection_id, CheckResult("ok"))
    after = world.conn.execute("SELECT count(*) FROM journal_events").fetchone()[0]
    assert after == before + 1  # only the change is journalled


def _conn(**kw) -> Connection:
    base = dict(
        connection_id="cn_1",
        provider="todoist",
        account_boundary="a",
        status="ok",
        scopes=(),
        last_checked_at=None,
        last_ok_at=None,
        expires_at=None,
        created_at="2026-12-12T00:00:00Z",
        revoked_at=None,
    )
    return Connection(**{**base, **kw})


def _iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_visible_status():
    now = datetime(2026, 12, 13, tzinfo=UTC)
    assert _conn().visible_status(now) == "connected"
    assert _conn(expires_at=_iso(now + timedelta(days=13))).visible_status(now) == "expiring"
    assert _conn(expires_at=_iso(now + timedelta(days=30))).visible_status(now) == "connected"
    assert _conn(expires_at=_iso(now - timedelta(seconds=1))).visible_status(now) == "expired"
    assert _conn(status="unreachable").visible_status(now) == "error"
    assert _conn(status="unchecked").visible_status(now) == "error"


def test_enable_pack_checks_values_against_the_manifest(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    with pytest.raises(ValueError, match="does not match"):
        store.enable_pack(world.conn, admin, registry, pack, {"github": ["not a repo"]})
    with pytest.raises(ValueError, match="not in pack"):
        store.enable_pack(world.conn, admin, registry, pack, {"slack": ["x"]})
    store.enable_pack(
        world.conn, admin, registry, pack, {"github": ["dhk/bosworth"], "todoist": ["p1"]}
    )
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    assert store.enabled_actors(world.conn, scope, registry) == {
        "todoist": frozenset({"p1"}),
        "drive": frozenset(),
        "github": frozenset({"dhk/bosworth"}),
    }
    bob = world.authorize(BOB, world.tenant_b, CAPABILITIES_READ)
    assert store.enabled_actors(world.conn, bob, registry) == {}


def test_enable_pack_replaces_the_previous_allowlist(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p1", "p2"]})
    store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p3"]})
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    assert store.enabled_packs(world.conn, scope) == {
        "agent-coordination": {"todoist": frozenset({"p3"})}
    }
    assert store.disable_pack(world.conn, admin, "agent-coordination")
    assert store.enabled_packs(world.conn, scope) == {}
    assert world.conn.execute("SELECT count(*) FROM pack_allowlist").fetchone()[0] == 0
