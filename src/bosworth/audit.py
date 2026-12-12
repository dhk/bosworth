"""Durable audit records: who, which tenant, what operation, the decision and why.

Design §10: allowed and denied tool calls, transport 401/403, validation failures and
admin CLI actions are audited. Audit rows hold no credentials, no tokens and no object
identifiers from requests, so a denied cross-tenant probe leaves nothing of the other
tenant's data in the record (AT-D8). The ``reason`` is for the operator only and is
never returned to a caller.

Adapted from Experiment 005 (``dhk/computational-experiments``,
``experiments/005-multi-tenant-mcp/src/mcptenancy/audit.py`` at 401023e), with the
owner's agreement (decision D14). Changes: a durable SQLite sink, a correlation ID,
the transport status and retention pruning.
"""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

from bosworth.store.db import utc_now

AUDIT_RETENTION_DAYS = 180  # decision D5


@dataclass(frozen=True, slots=True)
class AuditEvent:
    operation: str
    decision: str  # "allow" | "deny"
    reason: str  # short code; for denials, the cause. Never returned to callers.
    issuer: str | None = None
    subject: str | None = None
    tenant_id: str | None = None
    correlation_id: str | None = None
    transport_status: int | None = None
    at: str = field(default_factory=utc_now)

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


class AuditSink(Protocol):
    def emit(self, event: AuditEvent) -> None: ...


class MemoryAuditSink:
    """Keeps events in memory, for tests."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def emit(self, event: AuditEvent) -> None:
        self.events.append(event)


class SqliteAuditSink:
    """Writes each event to ``audit_events`` immediately (autocommit)."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def emit(self, event: AuditEvent) -> None:
        if event.decision not in ("allow", "deny"):
            raise ValueError("audit decision must be allow or deny")
        self._conn.execute(
            "INSERT INTO audit_events (audit_id, at, issuer, subject, tenant_id, operation,"
            " decision, reason, correlation_id, transport_status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "au_" + uuid.uuid4().hex,
                event.at,
                event.issuer,
                event.subject,
                event.tenant_id,
                event.operation,
                event.decision,
                event.reason,
                event.correlation_id,
                event.transport_status,
            ),
        )


def prune_audit(
    conn: sqlite3.Connection,
    *,
    retention_days: int = AUDIT_RETENTION_DAYS,
    now: datetime | None = None,
) -> int:
    """Delete audit rows older than the retention window; return how many went."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    cutoff = (now or datetime.now(UTC)) - timedelta(days=retention_days)
    cur = conn.execute(
        "DELETE FROM audit_events WHERE at < ?", (cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"),)
    )
    return cur.rowcount
