"""Cross-tenant isolation at the store level (AT-D7, AT-D8)."""

from __future__ import annotations

import sqlite3

import pytest

from bosworth.policy import WORK_READ, AccessDenied
from bosworth.store import journal, repository
from tests._store import ALICE, BOB

REQUEST_UUID = "6e8f2b9a-4c71-48d3-a527-3b90f1c6e248"


def _seed_tenant_a(world):
    admin = world.admin(world.tenant_a)
    item = repository.create_work(
        world.conn, admin, title="Experiment 005", identifiers=[("request_uuid", REQUEST_UUID)]
    )
    ref, _ = repository.upsert_source_ref(
        world.conn,
        admin,
        provider="github",
        account_boundary="dhk",
        native_id="dhk/computational-experiments#103",
        kind="pull_request",
    )
    repository.attach_source(
        world.conn,
        admin,
        work_id=item.work_id,
        source_ref_id=ref.source_ref_id,
        attached_by="owner",
    )
    return item, ref


def _probe(world, scope, work_id, source_ref_id, uuid_value):
    """Everything tenant B can learn about one set of identifiers."""
    return (
        repository.get_work(world.conn, scope, work_id),
        repository.find_work_by_identifier(world.conn, scope, uuid_value),
        repository.find_work_by_identifier(world.conn, scope, uuid_value, kind="request_uuid"),
        repository.list_identifiers(world.conn, scope, work_id),
        repository.get_source_ref(world.conn, scope, source_ref_id),
        repository.list_work_sources(world.conn, scope, work_id),
        journal.list_events(world.conn, scope, subject_ref=f"work:{work_id}"),
    )


def test_at_d7_other_tenant_ids_read_exactly_like_missing_ids(world):
    item, ref = _seed_tenant_a(world)
    # Tenant A sees its own data, so the probes below are meaningful.
    scope_a = world.authorize(ALICE, world.tenant_a, WORK_READ)
    assert repository.get_work(world.conn, scope_a, item.work_id) == item
    assert repository.find_work_by_identifier(world.conn, scope_a, REQUEST_UUID) == [item]

    scope_b = world.authorize(BOB, world.tenant_b, WORK_READ)
    foreign = _probe(world, scope_b, item.work_id, ref.source_ref_id, REQUEST_UUID)
    missing = _probe(
        world, scope_b, "wk_" + "0" * 32, "sr_" + "0" * 32, "00000000-0000-0000-0000-000000000000"
    )
    assert foreign == missing == (None, [], [], [], None, [], [])


def test_at_d7_attaching_other_tenant_objects_reads_like_missing(world):
    item, _ = _seed_tenant_a(world)
    scope_b = world.authorize(BOB, world.tenant_b, WORK_READ)
    own_ref, _ = repository.upsert_source_ref(
        world.conn, scope_b, provider="todoist", account_boundary="b", native_id="1", kind="task"
    )
    assert not repository.attach_source(
        world.conn,
        scope_b,
        work_id=item.work_id,
        source_ref_id=own_ref.source_ref_id,
        attached_by="resolver",
    )
    assert not repository.attach_source(
        world.conn,
        scope_b,
        work_id="wk_missing",
        source_ref_id=own_ref.source_ref_id,
        attached_by="resolver",
    )
    count = world.conn.execute("SELECT COUNT(*) FROM work_sources").fetchone()[0]
    assert count == 1  # only tenant A's own attachment


def test_same_native_id_in_two_tenants_is_two_source_refs(world):
    scope_a = world.authorize(ALICE, world.tenant_a, WORK_READ)
    scope_b = world.authorize(BOB, world.tenant_b, WORK_READ)
    kwargs = dict(provider="github", account_boundary="dhk", native_id="dhk/bosworth#1", kind="pr")
    ref_a, created_a = repository.upsert_source_ref(world.conn, scope_a, **kwargs)
    ref_b, created_b = repository.upsert_source_ref(world.conn, scope_b, **kwargs)
    assert created_a and created_b
    assert ref_a.source_ref_id != ref_b.source_ref_id
    assert repository.get_source_ref(world.conn, scope_b, ref_a.source_ref_id) is None


def test_journal_keys_are_per_tenant(world):
    scope_a = world.authorize(ALICE, world.tenant_a, WORK_READ)
    scope_b = world.authorize(BOB, world.tenant_b, WORK_READ)
    args = dict(event_type="source_observed", subject_ref="github:x", basis="rev1", summary={})
    a = journal.append_event(world.conn, scope_a, **args)
    b = journal.append_event(world.conn, scope_b, **args)
    assert a.created and b.created and a.event_id != b.event_id
    assert journal.count_events(world.conn, scope_a) == journal.count_events(world.conn, scope_b)


def test_at_d8_nothing_keyed_to_tenant_b_holds_tenant_a_identifiers(world):
    item, ref = _seed_tenant_a(world)
    secrets_of_a = {world.tenant_a, item.work_id, ref.source_ref_id, REQUEST_UUID, ref.native_id}

    # Tenant B probes with A's identifiers, by scope and by naming A's tenant directly.
    scope_b = world.authorize(BOB, world.tenant_b, WORK_READ)
    _probe(world, scope_b, item.work_id, ref.source_ref_id, REQUEST_UUID)
    with pytest.raises(AccessDenied):
        world.authorize(BOB, world.tenant_a, WORK_READ)
    # B also records its own observations.
    journal.append_event(
        world.conn,
        scope_b,
        event_type="source_observed",
        subject_ref="todoist:9",
        basis="r",
        summary={"completed": False},
    )

    def rows(sql, params=()):
        return [tuple(r) for r in world.conn.execute(sql, params)]

    tables = [
        r[0]
        for r in world.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND sql LIKE '%tenant_id%'"
        )
    ]
    keyed_to_b = []
    for table in tables:
        keyed_to_b += rows(f"SELECT * FROM {table} WHERE tenant_id = ?", (world.tenant_b,))  # noqa: S608
    keyed_to_b += rows(
        "SELECT * FROM audit_events WHERE subject = ? OR tenant_id = ?",
        (BOB.subject, world.tenant_b),
    )
    keyed_to_b += [
        tuple(e.as_dict().values()) for e in world.audit.events if e.subject == BOB.subject
    ]
    assert keyed_to_b, "the scan must see tenant B's rows"
    flat = " ".join(str(value) for row in keyed_to_b for value in row)
    for value in secrets_of_a:
        assert value not in flat


@pytest.mark.parametrize(
    ("issuer", "subject"),
    [
        (ALICE.issuer, " user_alice "),
        (ALICE.issuer, "user_alice\t"),
        (" " + ALICE.issuer, ALICE.subject),
    ],
)
def test_padded_identity_is_refused_not_trimmed(world, issuer, subject):
    # Tokens match on exact iss and sub, so trimming would grant a different principal.
    scope = world.admin(world.tenant_b)
    with pytest.raises(ValueError, match="whitespace"):
        repository.add_member(world.conn, scope, issuer=issuer, subject=subject, role="owner")
    with pytest.raises(ValueError, match="whitespace"):
        repository.revoke_member(world.conn, scope, issuer=issuer, subject=subject)
    with pytest.raises(AccessDenied):
        world.authorize(ALICE, world.tenant_b, WORK_READ)


def test_tenant_is_not_created_when_its_audit_record_fails(conn):
    class BrokenSink:
        def emit(self, event):
            raise sqlite3.OperationalError("disk I/O error")

    with pytest.raises(sqlite3.OperationalError):
        repository.create_tenant(conn, name="pilot", audit=BrokenSink(), actor="tester")
    assert repository.list_tenants(conn) == []
