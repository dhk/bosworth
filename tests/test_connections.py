"""Connections, sealed credentials and pack enablement in the store (design §6, §12.1)."""

from __future__ import annotations

import json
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
    rev = store.credential_revision(world.conn, scope, connection.connection_id)
    updated = store.record_check(
        world.conn,
        scope,
        connection.connection_id,
        CheckResult("ok", account_boundary="acct_9"),
        credential_revision=rev,
    )
    assert updated.status == "ok" and updated.account_boundary == "acct_9"
    assert updated.last_ok_at == updated.last_checked_at
    store.record_check(
        world.conn, scope, connection.connection_id, CheckResult("ok"), credential_revision=rev
    )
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


def test_enable_pack_adds_to_the_stored_allowlist_by_default(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p1", "p2"]})
    change = store.enable_pack(
        world.conn, admin, registry, pack, {"todoist": ["p2", "p3"], "github": ["dhk/bosworth"]}
    )
    expected = {"todoist": ("p1", "p2", "p3"), "github": ("dhk/bosworth",)}
    assert change.allowlist == expected
    assert change.added == {"todoist": ("p3",), "github": ("dhk/bosworth",)}
    assert change.dropped == {}
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    assert store.enabled_packs(world.conn, scope) == {
        "agent-coordination": {
            "todoist": frozenset({"p1", "p2", "p3"}),
            "github": frozenset({"dhk/bosworth"}),
        }
    }
    # re-enabling with no values keeps what is stored
    assert store.enable_pack(world.conn, admin, registry, pack, {}).allowlist == expected


def test_enable_pack_merge_respects_the_cap_on_the_merged_list(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    first = [f"p{i}" for i in range(store.MAX_ALLOWLIST_VALUES)]
    store.enable_pack(world.conn, admin, registry, pack, {"todoist": first})
    with pytest.raises(ValueError, match="too many"):
        store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["extra"]})


def test_enable_pack_replace_starts_over_and_reports_what_it_dropped(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    store.enable_pack(
        world.conn, admin, registry, pack, {"todoist": ["p1", "p2"], "github": ["dhk/bosworth"]}
    )
    change = store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p2"]}, replace=True)
    assert change.allowlist == {"todoist": ("p2",)}
    assert change.added == {}
    assert change.dropped == {"todoist": ("p1",), "github": ("dhk/bosworth",)}
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    assert store.enabled_packs(world.conn, scope) == {
        "agent-coordination": {"todoist": frozenset({"p2"})}
    }
    assert store.disable_pack(world.conn, admin, "agent-coordination")
    assert store.enabled_packs(world.conn, scope) == {}
    assert world.conn.execute("SELECT count(*) FROM pack_allowlist").fetchone()[0] == 0


def test_enable_pack_merge_drops_stored_values_the_manifest_no_longer_accepts(world, registry):
    pack = registry.pack("agent-coordination")
    admin = world.admin(world.tenant_a)
    store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p1"]})
    # a value stored under an older manifest, and one for an actor the pack dropped
    world.conn.executemany(
        "INSERT INTO pack_allowlist (tenant_id, pack_id, actor_id, value) VALUES (?, ?, ?, ?)",
        [
            (world.tenant_a, pack.id, "todoist", "not valid!"),
            (world.tenant_a, pack.id, "slack", "C123"),
        ],
    )
    change = store.enable_pack(world.conn, admin, registry, pack, {"todoist": ["p2"]})
    assert change.allowlist == {"todoist": ("p1", "p2")}
    assert change.dropped == {"slack": ("C123",), "todoist": ("not valid!",)}


# --- Copilot round on PR 17 -----------------------------------------------------------


def _check(world, connection, result, rev):
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    return store.record_check(
        world.conn, scope, connection.connection_id, result, credential_revision=rev
    )


def test_check_result_for_a_replaced_credential_is_discarded(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a, value="old")
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    old_rev = store.credential_revision(world.conn, scope, connection.connection_id)
    # A reconnect lands while the check of the old credential is in flight.
    connect(world, vault, registry, world.tenant_a, value="new")
    after = _check(world, connection, CheckResult("ok", account_boundary="acct_old"), old_rev)
    assert after.status == "unchecked" and after.last_checked_at is None
    assert after.account_boundary != "acct_old"
    new_rev = store.credential_revision(world.conn, scope, connection.connection_id)
    assert new_rev != old_rev
    assert _check(world, connection, CheckResult("ok"), new_rev).status == "ok"


def test_reconnect_forgets_what_was_learned_about_the_old_credential(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    rev = store.credential_revision(world.conn, scope, connection.connection_id)
    _check(
        world,
        connection,
        CheckResult(
            "ok", account_boundary="acct_9", scopes=("x",), expires_at="2027-01-01T00:00:00Z"
        ),
        rev,
    )
    replaced, was_replaced = connect(world, vault, registry, world.tenant_a, value="tok-2")
    assert was_replaced
    assert replaced.status == "unchecked"
    assert replaced.last_checked_at is None and replaced.last_ok_at is None
    assert replaced.expires_at is None
    assert replaced.account_boundary == store.UNVERIFIED_ACCOUNT
    assert replaced.scopes == registry.actor("todoist").manifest.credential.scopes
    claim = world.conn.execute(
        "SELECT check_claimed_at FROM connections WHERE connection_id = ?",
        (connection.connection_id,),
    ).fetchone()[0]
    assert claim is None


def test_failed_check_keeps_the_known_expiry(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    rev = store.credential_revision(world.conn, scope, connection.connection_id)
    expiry = "2026-12-01T00:00:00Z"
    _check(world, connection, CheckResult("ok", expires_at=expiry), rev)
    assert _check(world, connection, CheckResult("unreachable"), rev).expires_at == expiry
    assert _check(world, connection, CheckResult("unauthorized"), rev).expires_at == expiry
    # A successful check is authoritative: no expiry means the credential has none.
    assert _check(world, connection, CheckResult("ok"), rev).expires_at is None


def test_only_one_caller_claims_a_check(world, vault, registry):
    connection, _ = connect(world, vault, registry, world.tenant_a)
    scope = world.authorize(ALICE, world.tenant_a, CONNECTIONS_READ)
    now = datetime.now(UTC)
    claim = dict(now=now, interval=timedelta(minutes=5))
    assert store.claim_check(world.conn, scope, connection.connection_id, **claim)
    assert not store.claim_check(world.conn, scope, connection.connection_id, **claim)
    # After the claim ages out (say the claimant died), another caller may check.
    later = dict(now=now + timedelta(minutes=6), interval=timedelta(minutes=5))
    assert store.claim_check(world.conn, scope, connection.connection_id, **later)
    # A recorded check clears the claim and makes the connection fresh.
    rev = store.credential_revision(world.conn, scope, connection.connection_id)
    _check(world, connection, CheckResult("ok"), rev)
    assert not store.claim_check(world.conn, scope, connection.connection_id, **claim)


def test_pack_changes_are_journalled(world, registry):
    scope = world.admin(world.tenant_a)
    pack = registry.pack("agent-coordination")

    def events():
        return world.conn.execute(
            "SELECT e.summary_json, p.payload_json FROM journal_events e"
            " JOIN journal_payloads p USING (event_id)"
            " WHERE e.type = 'pack_changed' ORDER BY e.rowid"
        ).fetchall()

    store.enable_pack(world.conn, scope, registry, pack, {"todoist": ["abc"]})
    store.enable_pack(world.conn, scope, registry, pack, {"todoist": ["def", "ghi"]}, replace=True)
    assert store.disable_pack(world.conn, scope, pack.id)
    assert not store.disable_pack(world.conn, scope, pack.id)
    rows = [(json.loads(s), json.loads(p)) for s, p in events()]
    assert [s["change"] for s, _ in rows] == ["enabled", "enabled", "disabled"]
    assert [s["was_enabled"] for s, _ in rows] == [False, True, True]
    assert rows[1][0]["before"] == {"todoist": 1} and rows[1][0]["after"] == {"todoist": 2}
    assert rows[1][1] == {"before": {"todoist": ["abc"]}, "after": {"todoist": ["def", "ghi"]}}
    assert rows[2][1] == {"before": {"todoist": ["def", "ghi"]}, "after": {}}
