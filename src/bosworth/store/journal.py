"""Append-only, idempotent journal (design §9).

The idempotency key is SHA-256 over ``(tenant_id, type, subject_ref, basis)``, where
``basis`` is the source revision or the producer's event ID. Appending the same
observation again returns the existing event and writes nothing (AT-E4).

Bosworth records only what it observed or what the operator did. It never infers
activity and never writes a "session ended" event. Imported history carries
``origin='imported'``.

Summaries are small typed facts, never document bodies or tokens (design §10). The
optional payload lives in ``journal_payloads`` so it can be removed later while the
event row stays as a tombstone.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from bosworth.policy import (
    ADMIN_WRITE,
    CONNECTIONS_READ,
    CONTEXT_ASSEMBLE,
    WORK_READ,
    TenantScope,
)
from bosworth.store.db import transaction, utc_now

EVENT_TYPES: frozenset[str] = frozenset(
    {
        "source_observed",
        "version_changed",
        "relationship_recorded",
        "relationship_conflict_detected",
        "work_seeded",
        "canonical_designated",
        "note_recorded",
        "note_status_changed",
        "context_assembled",
        "connection_status_changed",
        "source_fetch_failed",
        "source_rate_limited",
        "membership_changed",
        "credential_rotated",
        "pack_changed",
    }
)
ORIGINS: frozenset[str] = frozenset({"observed", "imported"})

# Scopes that may record what Bosworth observes while serving a read, plus the operator.
# ``connections:read`` records a connection's status changing when it runs a check.
RECORDING_OPERATIONS: frozenset[str] = frozenset(
    {WORK_READ, CONTEXT_ASSEMBLE, CONNECTIONS_READ, ADMIN_WRITE}
)

MAX_SUMMARY_BYTES = 8 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class AppendResult:
    event_id: str
    created: bool


@dataclass(frozen=True, slots=True)
class JournalEvent:
    event_id: str
    type: str
    subject_ref: str
    origin: str
    actor: str | None
    summary: dict[str, object]
    occurred_at: str
    recorded_at: str


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def idempotency_key(tenant_id: str, event_type: str, subject_ref: str, basis: str) -> str:
    """SHA-256 over an unambiguous encoding of the four parts."""
    encoded = _canonical_json([tenant_id, event_type, subject_ref, basis]).encode()
    return hashlib.sha256(encoded).hexdigest()


def append_event(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    event_type: str,
    subject_ref: str,
    basis: str,
    summary: Mapping[str, object],
    occurred_at: str | None = None,
    origin: str = "observed",
    actor: str | None = None,
    payload: Mapping[str, object] | None = None,
) -> AppendResult:
    """Record an event once. A repeat with the same key returns the first event."""
    if scope.operation not in RECORDING_OPERATIONS:
        raise PermissionError("this scope cannot write to the journal")
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown journal event type: {event_type}")
    if origin not in ORIGINS:
        raise ValueError(f"unknown journal origin: {origin}")
    if not subject_ref or not basis:
        raise ValueError("subject_ref and basis are required")
    summary_json = _canonical_json(dict(summary))
    if len(summary_json.encode()) > MAX_SUMMARY_BYTES:
        raise ValueError("journal summary is too large")
    payload_json = None if payload is None else _canonical_json(dict(payload))
    if payload_json is not None and len(payload_json.encode()) > MAX_PAYLOAD_BYTES:
        raise ValueError("journal payload is too large")

    key = idempotency_key(scope.tenant_id, event_type, subject_ref, basis)
    now = utc_now()
    event_id = "ev_" + uuid.uuid4().hex
    with transaction(conn):
        cur = conn.execute(
            "INSERT INTO journal_events (event_id, tenant_id, idempotency_key, type, subject_ref,"
            " origin, actor, summary_json, occurred_at, recorded_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
            (
                event_id,
                scope.tenant_id,
                key,
                event_type,
                subject_ref,
                origin,
                actor,
                summary_json,
                occurred_at or now,
                now,
            ),
        )
        if cur.rowcount == 0:
            row = conn.execute(
                "SELECT event_id FROM journal_events WHERE tenant_id = ? AND idempotency_key = ?",
                (scope.tenant_id, key),
            ).fetchone()
            return AppendResult(event_id=row["event_id"], created=False)
        if payload_json is not None:
            conn.execute(
                "INSERT INTO journal_payloads (event_id, tenant_id, payload_json) VALUES (?, ?, ?)",
                (event_id, scope.tenant_id, payload_json),
            )
    return AppendResult(event_id=event_id, created=True)


def count_events(conn: sqlite3.Connection, scope: TenantScope) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM journal_events WHERE tenant_id = ?", (scope.tenant_id,)
    ).fetchone()
    return int(row["n"])


def list_events(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    subject_ref: str | None = None,
    limit: int = 100,
) -> list[JournalEvent]:
    """Events for this tenant, oldest first, optionally for one subject."""
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    sql = (
        "SELECT event_id, type, subject_ref, origin, actor, summary_json, occurred_at,"
        " recorded_at FROM journal_events WHERE tenant_id = ?"
    )
    params: list[object] = [scope.tenant_id]
    if subject_ref is not None:
        sql += " AND subject_ref = ?"
        params.append(subject_ref)
    sql += " ORDER BY recorded_at, rowid LIMIT ?"
    params.append(limit)
    return [
        JournalEvent(
            event_id=row["event_id"],
            type=row["type"],
            subject_ref=row["subject_ref"],
            origin=row["origin"],
            actor=row["actor"],
            summary=json.loads(row["summary_json"]),
            occurred_at=row["occurred_at"],
            recorded_at=row["recorded_at"],
        )
        for row in conn.execute(sql, params)
    ]


def latest_event(
    conn: sqlite3.Connection, scope: TenantScope, *, subject_ref: str, event_type: str
) -> JournalEvent | None:
    """The newest event of one type for one subject in this tenant, if any."""
    row = conn.execute(
        "SELECT event_id, type, subject_ref, origin, actor, summary_json, occurred_at,"
        " recorded_at FROM journal_events WHERE tenant_id = ? AND subject_ref = ? AND type = ?"
        " ORDER BY recorded_at DESC, rowid DESC LIMIT 1",
        (scope.tenant_id, subject_ref, event_type),
    ).fetchone()
    if row is None:
        return None
    return JournalEvent(
        event_id=row["event_id"],
        type=row["type"],
        subject_ref=row["subject_ref"],
        origin=row["origin"],
        actor=row["actor"],
        summary=json.loads(row["summary_json"]),
        occurred_at=row["occurred_at"],
        recorded_at=row["recorded_at"],
    )
