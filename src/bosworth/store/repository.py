"""Tenant-scoped data access: tenants, members, work items and source references.

Every function except ``create_tenant`` and the membership lookup that ``authorize``
uses takes a ``TenantScope`` and filters every query on ``scope.tenant_id``. A row in
another tenant is indistinguishable from a row that does not exist: both read as
``None`` or ``False`` (AT-D7).

Which scopes may do what:

* Reads: any scope in the tenant.
* Recording what Bosworth observes (source references, attachments by the resolver):
  ``work:read``, ``context:assemble`` or the operator's ``admin:write``.
* Owner and operator changes (members, seeded work, owner attachments):
  ``admin:write`` only, which only the host CLI can hold.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from bosworth.audit import AuditEvent, AuditSink
from bosworth.policy import (
    ADMIN_READ,
    ADMIN_WRITE,
    OPERATOR_ISSUER,
    ROLE_PERMISSIONS,
    Principal,
    TenantScope,
)
from bosworth.store import journal
from bosworth.store.db import transaction, utc_now

IDENTIFIER_KINDS: frozenset[str] = frozenset({"request_uuid", "response_uuid", "label"})
ATTACHED_BY: frozenset[str] = frozenset({"owner", "resolver"})

MAX_TITLE = 300
MAX_IDENTIFIER = 200
MAX_NATIVE_ID = 300
MAX_URL = 2048


@dataclass(frozen=True, slots=True)
class Tenant:
    tenant_id: str
    name: str
    created_at: str


@dataclass(frozen=True, slots=True)
class Member:
    issuer: str
    subject: str
    role: str
    created_at: str
    revoked_at: str | None


@dataclass(frozen=True, slots=True)
class WorkItem:
    work_id: str
    title: str
    created_by_principal: str
    created_at: str


@dataclass(frozen=True, slots=True)
class SourceRef:
    source_ref_id: str
    provider: str
    account_boundary: str
    native_id: str
    kind: str
    url: str | None
    first_seen_at: str


def _require(scope: TenantScope, allowed: Iterable[str]) -> None:
    if scope.operation not in allowed:
        raise PermissionError(f"scope for {scope.operation} cannot do this")


def _text(name: str, value: str, limit: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    value = value.strip()
    if not value or len(value) > limit:
        raise ValueError(f"{name} must be 1 to {limit} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{name} must not contain control characters")
    return value


def _identity(name: str, value: str, limit: int) -> str:
    """Validate an issuer or subject without changing it.

    Tokens are matched on the exact ``iss`` and ``sub`` strings, so trimming here would
    grant a membership to a different principal than the operator typed. Surrounding
    whitespace is refused rather than removed.
    """
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    if value != value.strip():
        raise ValueError(f"{name} must not start or end with whitespace")
    return _text(name, value, limit)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _actor(scope: TenantScope) -> str:
    return f"{scope.principal.issuer}|{scope.principal.subject}"


# --- tenants -------------------------------------------------------------------


def create_tenant(conn: sqlite3.Connection, *, name: str, audit: AuditSink, actor: str) -> Tenant:
    """Create a tenant. Host CLI only; audited as an operator action."""
    tenant = Tenant(_new_id("tn"), _text("name", name, MAX_TITLE), utc_now())
    # One transaction: a tenant never exists without its audit record.
    with transaction(conn):
        conn.execute(
            "INSERT INTO tenants (tenant_id, name, created_at) VALUES (?, ?, ?)",
            (tenant.tenant_id, tenant.name, tenant.created_at),
        )
        audit.emit(
            AuditEvent(
                operation="admin:create_tenant",
                decision="allow",
                reason="operator",
                issuer=OPERATOR_ISSUER,
                subject=actor,
                tenant_id=tenant.tenant_id,
            )
        )
    return tenant


def list_tenants(conn: sqlite3.Connection) -> list[Tenant]:
    """All tenants. Host CLI only: the operator already holds the database file."""
    return [
        Tenant(row["tenant_id"], row["name"], row["created_at"])
        for row in conn.execute("SELECT tenant_id, name, created_at FROM tenants ORDER BY rowid")
    ]


# --- membership ----------------------------------------------------------------


class SqliteMembershipStore:
    """Live membership lookup for ``policy.authorize``. No caching."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def active_roles(self, principal: Principal) -> dict[str, str]:
        rows = self._conn.execute(
            "SELECT m.tenant_id, m.role FROM memberships m"
            " JOIN principals p ON p.principal_id = m.principal_id"
            " WHERE p.issuer = ? AND p.subject = ? AND m.revoked_at IS NULL",
            (principal.issuer, principal.subject),
        ).fetchall()
        return {row["tenant_id"]: row["role"] for row in rows}


def _principal_id(
    conn: sqlite3.Connection, issuer: str, subject: str, *, create: bool
) -> str | None:
    row = conn.execute(
        "SELECT principal_id FROM principals WHERE issuer = ? AND subject = ?", (issuer, subject)
    ).fetchone()
    if row is not None:
        return row["principal_id"]
    if not create:
        return None
    principal_id = _new_id("pr")
    conn.execute(
        "INSERT INTO principals (principal_id, issuer, subject, created_at) VALUES (?, ?, ?, ?)",
        (principal_id, issuer, subject, utc_now()),
    )
    return principal_id


def add_member(
    conn: sqlite3.Connection, scope: TenantScope, *, issuer: str, subject: str, role: str
) -> bool:
    """Grant or restore membership. Returns False if it was already active."""
    _require(scope, {ADMIN_WRITE})
    issuer = _identity("issuer", issuer, MAX_URL)
    subject = _identity("subject", subject, MAX_IDENTIFIER)
    if issuer == OPERATOR_ISSUER:
        raise ValueError("the operator issuer cannot hold a membership")
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"unknown role: {role}")
    with transaction(conn):
        principal_id = _principal_id(conn, issuer, subject, create=True)
        row = conn.execute(
            "SELECT role, revoked_at FROM memberships WHERE tenant_id = ? AND principal_id = ?",
            (scope.tenant_id, principal_id),
        ).fetchone()
        now = utc_now()
        if row is not None and row["revoked_at"] is None and row["role"] == role:
            return False
        if row is None:
            conn.execute(
                "INSERT INTO memberships (tenant_id, principal_id, role, created_at)"
                " VALUES (?, ?, ?, ?)",
                (scope.tenant_id, principal_id, role, now),
            )
        else:
            conn.execute(
                "UPDATE memberships SET role = ?, revoked_at = NULL"
                " WHERE tenant_id = ? AND principal_id = ?",
                (role, scope.tenant_id, principal_id),
            )
        journal.append_event(
            conn,
            scope,
            event_type="membership_changed",
            subject_ref=f"principal:{principal_id}",
            basis=_new_id("op"),
            summary={"change": "granted", "role": role},
            actor=_actor(scope),
        )
    return True


def revoke_member(
    conn: sqlite3.Connection, scope: TenantScope, *, issuer: str, subject: str
) -> bool:
    """Revoke an active membership. Takes effect on the next request (AT-D6)."""
    _require(scope, {ADMIN_WRITE})
    issuer = _identity("issuer", issuer, MAX_URL)
    subject = _identity("subject", subject, MAX_IDENTIFIER)
    with transaction(conn):
        principal_id = _principal_id(conn, issuer, subject, create=False)
        if principal_id is None:
            return False
        cur = conn.execute(
            "UPDATE memberships SET revoked_at = ?"
            " WHERE tenant_id = ? AND principal_id = ? AND revoked_at IS NULL",
            (utc_now(), scope.tenant_id, principal_id),
        )
        if cur.rowcount == 0:
            return False
        journal.append_event(
            conn,
            scope,
            event_type="membership_changed",
            subject_ref=f"principal:{principal_id}",
            basis=_new_id("op"),
            summary={"change": "revoked"},
            actor=_actor(scope),
        )
    return True


def list_members(conn: sqlite3.Connection, scope: TenantScope) -> list[Member]:
    _require(scope, {ADMIN_READ, ADMIN_WRITE})
    return [
        Member(row["issuer"], row["subject"], row["role"], row["created_at"], row["revoked_at"])
        for row in conn.execute(
            "SELECT p.issuer, p.subject, m.role, m.created_at, m.revoked_at FROM memberships m"
            " JOIN principals p ON p.principal_id = m.principal_id"
            " WHERE m.tenant_id = ? ORDER BY m.created_at, p.issuer, p.subject",
            (scope.tenant_id,),
        )
    ]


# --- work items ----------------------------------------------------------------


def create_work(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    title: str,
    identifiers: Iterable[tuple[str, str]] = (),
) -> WorkItem:
    """Seed a work item with its identifiers (owner action through the host CLI)."""
    _require(scope, {ADMIN_WRITE})
    pairs: list[tuple[str, str]] = []
    for kind, value in identifiers:
        if kind not in IDENTIFIER_KINDS:
            raise ValueError(f"unknown identifier kind: {kind}")
        pairs.append((kind, _text("identifier", value, MAX_IDENTIFIER)))
    item = WorkItem(_new_id("wk"), _text("title", title, MAX_TITLE), _actor(scope), utc_now())
    with transaction(conn):
        conn.execute(
            "INSERT INTO work_items (work_id, tenant_id, title, created_by_principal, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (item.work_id, scope.tenant_id, item.title, item.created_by_principal, item.created_at),
        )
        for kind, value in pairs:
            try:
                conn.execute(
                    "INSERT INTO work_identifiers (tenant_id, work_id, kind, value)"
                    " VALUES (?, ?, ?, ?)",
                    (scope.tenant_id, item.work_id, kind, value),
                )
            except sqlite3.IntegrityError:
                raise ValueError(f"{kind} is already used by another work item") from None
        journal.append_event(
            conn,
            scope,
            event_type="work_seeded",
            subject_ref=f"work:{item.work_id}",
            basis=item.work_id,
            summary={"identifier_kinds": sorted({k for k, _ in pairs})},
            origin="imported",
            actor=item.created_by_principal,
        )
    return item


def _clean_title(title: str) -> str:
    """A source's title made safe for a work item: no control characters, bounded."""
    text = "".join(" " if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in title)
    return " ".join(text.split())[:MAX_TITLE].strip()


def register_observed_work(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    title: str,
    identifiers: Iterable[tuple[str, str]],
) -> tuple[WorkItem, bool]:
    """Register a work item that the resolver found in the sources (design §7.1).

    Only a request or response UUID seen in a live source object makes one, so
    ``find_work`` works without the owner seeding every item first. Returns the item
    and whether it was created; if another call registered the same identifier first,
    that item is returned instead. Recorded as ``work_seeded`` with origin ``observed``.
    """
    _require(scope, journal.RECORDING_OPERATIONS)
    pairs: list[tuple[str, str]] = []
    for kind, value in identifiers:
        if kind not in ("request_uuid", "response_uuid"):
            raise ValueError("observed work is keyed by request or response UUIDs only")
        pairs.append((kind, _text("identifier", value, MAX_IDENTIFIER)))
    if not pairs:
        raise ValueError("observed work needs an identifier")
    for kind, value in pairs:
        existing = find_work_by_identifier(conn, scope, value, kind=kind)
        if existing:
            return existing[0], False
    item = WorkItem(
        _new_id("wk"),
        _clean_title(title) or f"Work {pairs[0][1]}",
        "bosworth:resolver",
        utc_now(),
    )
    try:
        with transaction(conn):
            conn.execute(
                "INSERT INTO work_items (work_id, tenant_id, title, created_by_principal,"
                " created_at) VALUES (?, ?, ?, ?, ?)",
                (
                    item.work_id,
                    scope.tenant_id,
                    item.title,
                    item.created_by_principal,
                    item.created_at,
                ),
            )
            for kind, value in pairs:
                conn.execute(
                    "INSERT INTO work_identifiers (tenant_id, work_id, kind, value)"
                    " VALUES (?, ?, ?, ?)",
                    (scope.tenant_id, item.work_id, kind, value),
                )
            journal.append_event(
                conn,
                scope,
                event_type="work_seeded",
                subject_ref=f"work:{item.work_id}",
                basis=item.work_id,
                summary={"identifier_kinds": sorted({k for k, _ in pairs}), "by": "resolver"},
            )
    except sqlite3.IntegrityError:
        for _kind, value in pairs:  # registered meanwhile by another call
            existing = find_work_by_identifier(conn, scope, value)
            if existing:
                return existing[0], False
        raise
    return item, True


def add_observed_identifier(
    conn: sqlite3.Connection, scope: TenantScope, work_id: str, kind: str, value: str
) -> bool:
    """Add an identifier the sources tie to this work. False if already held anywhere."""
    _require(scope, journal.RECORDING_OPERATIONS)
    if kind not in ("request_uuid", "response_uuid"):
        raise ValueError("observed identifiers are request or response UUIDs only")
    value = _text("identifier", value, MAX_IDENTIFIER)
    if get_work(conn, scope, work_id) is None:
        return False
    cur = conn.execute(
        "INSERT INTO work_identifiers (tenant_id, work_id, kind, value) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (tenant_id, kind, value) DO NOTHING",
        (scope.tenant_id, work_id, kind, value),
    )
    return cur.rowcount == 1


def get_work(conn: sqlite3.Connection, scope: TenantScope, work_id: str) -> WorkItem | None:
    """The work item, or None if absent or in another tenant (same answer)."""
    row = conn.execute(
        "SELECT work_id, title, created_by_principal, created_at FROM work_items"
        " WHERE tenant_id = ? AND work_id = ?",
        (scope.tenant_id, work_id),
    ).fetchone()
    if row is None:
        return None
    return WorkItem(row["work_id"], row["title"], row["created_by_principal"], row["created_at"])


def find_work_by_identifier(
    conn: sqlite3.Connection, scope: TenantScope, value: str, *, kind: str | None = None
) -> list[WorkItem]:
    """Work items carrying ``value`` as an identifier, in this tenant only."""
    sql = (
        "SELECT DISTINCT w.work_id, w.title, w.created_by_principal, w.created_at"
        " FROM work_identifiers i JOIN work_items w ON w.work_id = i.work_id"
        " WHERE i.tenant_id = ? AND w.tenant_id = ? AND i.value = ?"
    )
    params: list[object] = [scope.tenant_id, scope.tenant_id, value]
    if kind is not None:
        sql += " AND i.kind = ?"
        params.append(kind)
    sql += " ORDER BY w.created_at, w.work_id"
    return [
        WorkItem(row["work_id"], row["title"], row["created_by_principal"], row["created_at"])
        for row in conn.execute(sql, params)
    ]


def list_identifiers(
    conn: sqlite3.Connection, scope: TenantScope, work_id: str
) -> list[tuple[str, str]]:
    return [
        (row["kind"], row["value"])
        for row in conn.execute(
            "SELECT kind, value FROM work_identifiers WHERE tenant_id = ? AND work_id = ?"
            " ORDER BY kind, value",
            (scope.tenant_id, work_id),
        )
    ]


# --- source references ---------------------------------------------------------


def upsert_source_ref(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    provider: str,
    account_boundary: str,
    native_id: str,
    kind: str,
    url: str | None = None,
) -> tuple[SourceRef, bool]:
    """Return the source reference for this identity, creating it once.

    Identity is ``(provider, account_boundary, native_id)``; title and URL are not
    identity, so a second call with a different URL returns the existing row unchanged.
    """
    _require(scope, journal.RECORDING_OPERATIONS)
    provider = _text("provider", provider, 40)
    account_boundary = _text("account_boundary", account_boundary, MAX_IDENTIFIER)
    native_id = _text("native_id", native_id, MAX_NATIVE_ID)
    kind = _text("kind", kind, 40)
    if url is not None:
        url = _text("url", url, MAX_URL)
    candidate = _new_id("sr")
    with transaction(conn):
        cur = conn.execute(
            "INSERT INTO source_refs (source_ref_id, tenant_id, provider, account_boundary,"
            " native_id, kind, url, first_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT (tenant_id, provider, account_boundary, native_id) DO NOTHING",
            (
                candidate,
                scope.tenant_id,
                provider,
                account_boundary,
                native_id,
                kind,
                url,
                utc_now(),
            ),
        )
        created = cur.rowcount == 1
        row = conn.execute(
            "SELECT source_ref_id, provider, account_boundary, native_id, kind, url, first_seen_at"
            " FROM source_refs WHERE tenant_id = ? AND provider = ? AND account_boundary = ?"
            " AND native_id = ?",
            (scope.tenant_id, provider, account_boundary, native_id),
        ).fetchone()
    return SourceRef(*row), created


def get_source_ref(
    conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str
) -> SourceRef | None:
    row = conn.execute(
        "SELECT source_ref_id, provider, account_boundary, native_id, kind, url, first_seen_at"
        " FROM source_refs WHERE tenant_id = ? AND source_ref_id = ?",
        (scope.tenant_id, source_ref_id),
    ).fetchone()
    return None if row is None else SourceRef(*row)


def attach_source(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    work_id: str,
    source_ref_id: str,
    attached_by: str,
) -> bool:
    """Attach a source to a work item in the same tenant. False if either is absent
    (or in another tenant) or the attachment already exists."""
    if attached_by not in ATTACHED_BY:
        raise ValueError(f"unknown attached_by: {attached_by}")
    _require(scope, {ADMIN_WRITE} if attached_by == "owner" else journal.RECORDING_OPERATIONS)
    with transaction(conn):
        if (
            get_work(conn, scope, work_id) is None
            or get_source_ref(conn, scope, source_ref_id) is None
        ):
            return False
        cur = conn.execute(
            "INSERT INTO work_sources (tenant_id, work_id, source_ref_id, attached_by)"
            " VALUES (?, ?, ?, ?) ON CONFLICT (work_id, source_ref_id) DO NOTHING",
            (scope.tenant_id, work_id, source_ref_id, attached_by),
        )
    return cur.rowcount == 1


def list_work_sources(
    conn: sqlite3.Connection, scope: TenantScope, work_id: str
) -> list[SourceRef]:
    return [
        SourceRef(*row)
        for row in conn.execute(
            "SELECT s.source_ref_id, s.provider, s.account_boundary, s.native_id, s.kind, s.url,"
            " s.first_seen_at FROM work_sources ws"
            " JOIN source_refs s ON s.source_ref_id = ws.source_ref_id"
            " WHERE ws.tenant_id = ? AND s.tenant_id = ? AND ws.work_id = ?"
            " ORDER BY s.first_seen_at, s.source_ref_id",
            (scope.tenant_id, scope.tenant_id, work_id),
        )
    ]
