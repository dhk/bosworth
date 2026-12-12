"""Journal idempotency and durability (design §9; AT-E3, AT-E4 at store level)."""

from __future__ import annotations

import pytest

from bosworth.policy import CAPABILITIES_READ, WORK_READ
from bosworth.store import journal, repository
from bosworth.store.db import open_store
from tests._store import ALICE, World, build_world

COUNTED_TABLES = ("journal_events", "journal_payloads", "source_refs", "work_sources")


def _counts(conn):
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in COUNTED_TABLES}  # noqa: S608


def _ingest(conn, scope, work_id):
    """One store-level pass of what the resolver will do: observe, record, attach."""
    for native_id, revision in [
        ("dhk/computational-experiments#103", "29d7495"),
        ("drive:1", "r7"),
    ]:
        ref, _ = repository.upsert_source_ref(
            conn,
            scope,
            provider="github",
            account_boundary="dhk",
            native_id=native_id,
            kind="pull_request",
            url=f"https://example.test/{native_id}",
        )
        repository.attach_source(
            conn, scope, work_id=work_id, source_ref_id=ref.source_ref_id, attached_by="resolver"
        )
        journal.append_event(
            conn,
            scope,
            event_type="source_observed",
            subject_ref=f"source:{ref.source_ref_id}",
            basis=revision,
            summary={"revision": revision},
            payload={"state": "merged"},
        )


def test_at_e4_repeated_ingestion_changes_nothing_after_the_first(world):
    item = repository.create_work(world.conn, world.admin(world.tenant_a), title="Exp 005")
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    _ingest(world.conn, scope, item.work_id)
    after_first = _counts(world.conn)
    _ingest(world.conn, scope, item.work_id)
    _ingest(world.conn, scope, item.work_id)
    assert _counts(world.conn) == after_first


def test_append_returns_the_first_event_on_repeat(world):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    args = dict(
        event_type="version_changed", subject_ref="source:s1", basis="rev2", summary={"a": 1}
    )
    first = journal.append_event(world.conn, scope, **args)
    again = journal.append_event(world.conn, scope, **{**args, "summary": {"a": 2}})
    assert first.created and not again.created and again.event_id == first.event_id
    [event] = journal.list_events(world.conn, scope, subject_ref="source:s1")
    assert event.summary == {"a": 1}  # the first observation stands


def test_new_revision_is_a_new_event(world):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    base = dict(event_type="version_changed", subject_ref="source:s1", summary={})
    before = journal.count_events(world.conn, scope)
    assert journal.append_event(world.conn, scope, basis="rev1", **base).created
    assert journal.append_event(world.conn, scope, basis="rev2", **base).created
    assert journal.count_events(world.conn, scope) == before + 2


def test_idempotency_key_encoding_is_unambiguous():
    assert journal.idempotency_key("t", "a|b", "c", "d") != journal.idempotency_key(
        "t", "a", "b|c", "d"
    )
    assert len(journal.idempotency_key("t", "x", "y", "z")) == 64


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"event_type": "session_ended"}, "unknown journal event type"),
        ({"origin": "inferred"}, "unknown journal origin"),
        ({"basis": ""}, "required"),
        ({"summary": {"x": "y" * 9000}}, "summary is too large"),
        ({"payload": {"x": "y" * 70000}}, "payload is too large"),
    ],
)
def test_bad_events_are_refused(world, kwargs, message):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    args = dict(event_type="source_observed", subject_ref="s", basis="b", summary={})
    before = journal.count_events(world.conn, scope)
    with pytest.raises(ValueError, match=message):
        journal.append_event(world.conn, scope, **{**args, **kwargs})
    assert journal.count_events(world.conn, scope) == before


def test_read_only_scopes_cannot_write(world):
    scope = world.authorize(ALICE, world.tenant_a, CAPABILITIES_READ)
    with pytest.raises(PermissionError):
        journal.append_event(
            world.conn, scope, event_type="source_observed", subject_ref="s", basis="b", summary={}
        )
    with pytest.raises(PermissionError):
        repository.upsert_source_ref(
            world.conn, scope, provider="p", account_boundary="a", native_id="n", kind="k"
        )


def test_list_events_limit_is_bounded(world):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    for bad in (0, 1001):
        with pytest.raises(ValueError):
            journal.list_events(world.conn, scope, limit=bad)


def test_at_e3_restart_keeps_ids_and_counts(tmp_path):
    path = tmp_path / "bosworth.db"
    conn = open_store(path)
    world = build_world(conn)
    item = repository.create_work(
        conn,
        world.admin(world.tenant_a),
        title="Exp 005",
        identifiers=[("request_uuid", "6e8f2b9a-4c71-48d3-a527-3b90f1c6e248")],
    )
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    _ingest(conn, scope, item.work_id)
    sources_before = repository.list_work_sources(conn, scope, item.work_id)
    events_before = journal.count_events(conn, scope)
    tenant_a = world.tenant_a
    conn.close()

    # A new process: fresh connection, migrations re-run, membership read from disk.
    conn = open_store(path)
    try:
        world2 = World(conn, world.audit, tenant_a, world.tenant_b)
        scope = world2.authorize(ALICE, tenant_a, WORK_READ)
        assert repository.get_work(conn, scope, item.work_id) == item
        assert repository.find_work_by_identifier(
            conn, scope, "6e8f2b9a-4c71-48d3-a527-3b90f1c6e248"
        ) == [item]
        assert repository.list_work_sources(conn, scope, item.work_id) == sources_before
        assert journal.count_events(conn, scope) == events_before
        _ingest(conn, scope, item.work_id)  # still idempotent after restart
        assert journal.count_events(conn, scope) == events_before
    finally:
        conn.close()
