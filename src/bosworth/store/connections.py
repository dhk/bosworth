"""Connections, sealed credentials and pack enablement, per tenant (design §6, §12.1).

Like the rest of the store, every function takes a ``TenantScope`` and filters on its
tenant, so another tenant's connection reads as absent.

Which scopes may do what:

* ``admin:write`` (host CLI only): connect, disconnect, enable and disable packs.
* ``connections:read``, ``capabilities:read``, ``work:read``, ``context:assemble`` and
  the operator: read connections and enabled packs.
* ``connections:read``, ``work:read``, ``context:assemble`` and the operator: open a
  credential to call an adapter, and record a check's outcome. ``capabilities:read``
  only reads stored state and never opens a credential.

A credential never leaves this module except as a ``Secret`` handed to an adapter.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from bosworth.actors.contract import CheckResult
from bosworth.actors.pack import WorkPack
from bosworth.actors.registry import Registry
from bosworth.policy import (
    ADMIN_READ,
    ADMIN_WRITE,
    CAPABILITIES_READ,
    CONNECTIONS_READ,
    CONTEXT_ASSEMBLE,
    WORK_READ,
    TenantScope,
)
from bosworth.store import journal
from bosworth.store.db import transaction, utc_now
from bosworth.vault import Secret, Vault

READ_OPERATIONS = frozenset(
    {CONNECTIONS_READ, CAPABILITIES_READ, WORK_READ, CONTEXT_ASSEMBLE, ADMIN_READ, ADMIN_WRITE}
)
CREDENTIAL_OPERATIONS = frozenset({CONNECTIONS_READ, WORK_READ, CONTEXT_ASSEMBLE, ADMIN_WRITE})
WRITE_OPERATIONS = frozenset({ADMIN_WRITE})

EXPIRY_WARNING = timedelta(days=14)
UNVERIFIED_ACCOUNT = "unverified"
MAX_ALLOWLIST_VALUES = 50
MAX_ACCOUNT_BOUNDARY = 200


@dataclass(frozen=True, slots=True)
class Connection:
    connection_id: str
    provider: str
    account_boundary: str
    status: str  # stored: unchecked | ok | unauthorized | unreachable | revoked
    scopes: tuple[str, ...]
    last_checked_at: str | None
    last_ok_at: str | None
    expires_at: str | None
    created_at: str
    revoked_at: str | None

    def visible_status(self, now: datetime) -> str:
        """The status callers see (design §7.5)."""
        if self.revoked_at is not None or self.status == "revoked":
            return "revoked"
        expires = _parse(self.expires_at)
        if expires is not None and expires <= now:
            return "expired"
        if self.status == "ok":
            if expires is not None and expires - now <= EXPIRY_WARNING:
                return "expiring"
            return "connected"
        return "error"


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _require(scope: TenantScope, allowed: Iterable[str]) -> None:
    if scope.operation not in allowed:
        raise PermissionError(f"scope for {scope.operation} cannot do this")


def _row(row: sqlite3.Row) -> Connection:
    return Connection(
        connection_id=row["connection_id"],
        provider=row["provider"],
        account_boundary=row["account_boundary"],
        status=row["status"],
        scopes=tuple(json.loads(row["scopes_json"])),
        last_checked_at=row["last_checked_at"],
        last_ok_at=row["last_ok_at"],
        expires_at=row["expires_at"],
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
    )


# Fixed column list. f-strings below only splice this constant; values are bound.
_COLUMNS = (
    "connection_id, provider, account_boundary, status, scopes_json, last_checked_at,"
    " last_ok_at, expires_at, created_at, revoked_at"
)


def _actor_label(scope: TenantScope) -> str:
    return f"{scope.principal.issuer}|{scope.principal.subject}"


# --- connections -----------------------------------------------------------------


def connect_source(
    conn: sqlite3.Connection,
    scope: TenantScope,
    vault: Vault,
    registry: Registry,
    *,
    actor_id: str,
    secret: Secret,
) -> tuple[Connection, bool]:
    """Store a credential for ``actor_id``. Returns ``(connection, replaced)``.

    If the tenant already has an active connection to the actor, its credential is
    replaced (a reconnect) and its status goes back to ``unchecked``.
    """
    _require(scope, WRITE_OPERATIONS)
    actor = registry.actor(actor_id)
    if actor is None:
        raise ValueError("unknown actor")
    now = utc_now()
    with transaction(conn):
        existing = active_connection(conn, scope, actor_id)
        if existing is None:
            connection_id = f"cn_{uuid.uuid4().hex}"
            conn.execute(
                f"INSERT INTO connections ({_COLUMNS}, tenant_id)"  # noqa: S608
                " VALUES (?, ?, ?, 'unchecked', ?, NULL, NULL, NULL, ?, NULL, ?)",
                (
                    connection_id,
                    actor_id,
                    UNVERIFIED_ACCOUNT,
                    json.dumps(list(actor.manifest.credential.scopes)),
                    now,
                    scope.tenant_id,
                ),
            )
        else:
            connection_id = existing.connection_id
            conn.execute(
                "DELETE FROM credentials WHERE tenant_id = ? AND connection_id = ?",
                (scope.tenant_id, connection_id),
            )
            # Nothing learned about the old credential applies to the new one.
            conn.execute(
                "UPDATE connections SET status = 'unchecked', expires_at = NULL,"
                " last_checked_at = NULL, check_claimed_at = NULL, last_ok_at = NULL,"
                " account_boundary = ?, scopes_json = ?"
                " WHERE tenant_id = ? AND connection_id = ?",
                (
                    UNVERIFIED_ACCOUNT,
                    json.dumps(list(actor.manifest.credential.scopes)),
                    scope.tenant_id,
                    connection_id,
                ),
            )
        ciphertext, nonce = vault.seal(
            secret, tenant_id=scope.tenant_id, connection_id=connection_id
        )
        conn.execute(
            "INSERT INTO credentials (connection_id, tenant_id, ciphertext, nonce, key_version,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (connection_id, scope.tenant_id, ciphertext, nonce, vault.key_version, now),
        )
        journal.append_event(
            conn,
            scope,
            event_type="credential_rotated" if existing else "connection_status_changed",
            subject_ref=f"connection:{connection_id}",
            basis=f"connect:{uuid.uuid4().hex}",
            summary={"provider": actor_id, "status": "unchecked"},
            actor=_actor_label(scope),
        )
    found = get_connection(conn, scope, connection_id)
    if found is None:  # written in the same transaction; cannot happen
        raise RuntimeError("connection vanished after insert")
    return found, existing is not None


def disconnect_source(conn: sqlite3.Connection, scope: TenantScope, connection_id: str) -> bool:
    """Delete the credential and mark the connection revoked. False if absent."""
    _require(scope, WRITE_OPERATIONS)
    with transaction(conn):
        current = get_connection(conn, scope, connection_id)
        if current is None or current.revoked_at is not None:
            return False
        conn.execute(
            "DELETE FROM credentials WHERE tenant_id = ? AND connection_id = ?",
            (scope.tenant_id, connection_id),
        )
        conn.execute(
            "UPDATE connections SET status = 'revoked', revoked_at = ?"
            " WHERE tenant_id = ? AND connection_id = ?",
            (utc_now(), scope.tenant_id, connection_id),
        )
        journal.append_event(
            conn,
            scope,
            event_type="connection_status_changed",
            subject_ref=f"connection:{connection_id}",
            basis="revoked",
            summary={"provider": current.provider, "status": "revoked"},
            actor=_actor_label(scope),
        )
    return True


def get_connection(
    conn: sqlite3.Connection, scope: TenantScope, connection_id: object
) -> Connection | None:
    _require(scope, READ_OPERATIONS)
    if not isinstance(connection_id, str) or not connection_id:
        return None
    row = conn.execute(
        f"SELECT {_COLUMNS} FROM connections WHERE tenant_id = ? AND connection_id = ?",  # noqa: S608
        (scope.tenant_id, connection_id),
    ).fetchone()
    return _row(row) if row else None


def active_connection(
    conn: sqlite3.Connection, scope: TenantScope, actor_id: str
) -> Connection | None:
    _require(scope, READ_OPERATIONS)
    row = conn.execute(
        f"SELECT {_COLUMNS} FROM connections"  # noqa: S608
        " WHERE tenant_id = ? AND provider = ? AND revoked_at IS NULL",
        (scope.tenant_id, actor_id),
    ).fetchone()
    return _row(row) if row else None


def list_connections(
    conn: sqlite3.Connection, scope: TenantScope, *, include_revoked: bool = False
) -> list[Connection]:
    _require(scope, READ_OPERATIONS)
    where = "" if include_revoked else " AND revoked_at IS NULL"
    rows = conn.execute(
        f"SELECT {_COLUMNS} FROM connections WHERE tenant_id = ?{where}"  # noqa: S608  # noqa: S608
        " ORDER BY provider, created_at",
        (scope.tenant_id,),
    ).fetchall()
    return [_row(r) for r in rows]


def open_credential(
    conn: sqlite3.Connection, scope: TenantScope, vault: Vault, connection_id: str
) -> Secret | None:
    """Decrypt the credential for an active connection, or ``None``."""
    _require(scope, CREDENTIAL_OPERATIONS)
    row = conn.execute(
        "SELECT c.ciphertext, c.nonce FROM credentials c"
        " JOIN connections n ON n.connection_id = c.connection_id"
        " WHERE c.tenant_id = ? AND n.tenant_id = ? AND c.connection_id = ?"
        " AND n.revoked_at IS NULL",
        (scope.tenant_id, scope.tenant_id, connection_id),
    ).fetchone()
    if row is None:
        return None
    return vault.open(
        bytes(row["ciphertext"]),
        bytes(row["nonce"]),
        tenant_id=scope.tenant_id,
        connection_id=connection_id,
    )


def _revision(conn: sqlite3.Connection, scope: TenantScope, connection_id: str) -> str | None:
    row = conn.execute(
        "SELECT nonce FROM credentials WHERE tenant_id = ? AND connection_id = ?",
        (scope.tenant_id, connection_id),
    ).fetchone()
    return bytes(row["nonce"]).hex() if row else None


def credential_revision(
    conn: sqlite3.Connection, scope: TenantScope, connection_id: str
) -> str | None:
    """An opaque marker that changes whenever the credential is replaced.

    It is the seal's random nonce, which is new on every connect. Not secret.
    """
    _require(scope, CREDENTIAL_OPERATIONS)
    return _revision(conn, scope, connection_id)


def claim_check(
    conn: sqlite3.Connection,
    scope: TenantScope,
    connection_id: str,
    *,
    now: datetime,
    interval: timedelta,
) -> bool:
    """Atomically claim the right to check a connection now.

    True for exactly one caller while the last check (and any claim) is older than
    ``interval``, so concurrent tool calls start at most one live check.
    """
    _require(scope, CREDENTIAL_OPERATIONS)
    stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff = (now - interval).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    with transaction(conn):
        cur = conn.execute(
            "UPDATE connections SET check_claimed_at = ?"
            " WHERE tenant_id = ? AND connection_id = ? AND revoked_at IS NULL"
            " AND (last_checked_at IS NULL OR last_checked_at <= ?)"
            " AND (check_claimed_at IS NULL OR check_claimed_at <= ?)",
            (stamp, scope.tenant_id, connection_id, cutoff, cutoff),
        )
    return cur.rowcount == 1


def record_check(
    conn: sqlite3.Connection,
    scope: TenantScope,
    connection_id: str,
    result: CheckResult,
    *,
    credential_revision: str | None,
) -> Connection | None:
    """Store a check's outcome; journal the change when the status moves.

    ``credential_revision`` is what :func:`credential_revision` returned before the
    check ran. If the credential has been replaced since, the result belongs to the
    old one and is discarded, so a reconnect is never marked by a stale check.
    """
    _require(scope, CREDENTIAL_OPERATIONS)
    now = utc_now()
    with transaction(conn):
        before = get_connection(conn, scope, connection_id)
        if before is None or before.revoked_at is not None:
            return None
        if _revision(conn, scope, connection_id) != credential_revision:
            conn.execute(
                "UPDATE connections SET check_claimed_at = NULL"
                " WHERE tenant_id = ? AND connection_id = ?",
                (scope.tenant_id, connection_id),
            )
            return get_connection(conn, scope, connection_id)
        # A failed check that learns no expiry keeps the one already known.
        expires_at = result.expires_at
        if expires_at is None and result.outcome != "ok":
            expires_at = before.expires_at
        account = before.account_boundary
        if result.account_boundary:
            account = result.account_boundary.strip()[:MAX_ACCOUNT_BOUNDARY] or account
        scopes = list(result.scopes) if result.scopes else list(before.scopes)
        conn.execute(
            "UPDATE connections SET status = ?, account_boundary = ?, scopes_json = ?,"
            " last_checked_at = ?, check_claimed_at = NULL,"
            " last_ok_at = CASE WHEN ? = 'ok' THEN ? ELSE last_ok_at END,"
            " expires_at = ? WHERE tenant_id = ? AND connection_id = ?",
            (
                result.outcome,
                account,
                json.dumps(scopes),
                now,
                result.outcome,
                now,
                expires_at,
                scope.tenant_id,
                connection_id,
            ),
        )
        if before.status != result.outcome:
            journal.append_event(
                conn,
                scope,
                event_type="connection_status_changed",
                subject_ref=f"connection:{connection_id}",
                basis=f"check:{now}:{result.outcome}",
                summary={"provider": before.provider, "status": result.outcome},
            )
    return get_connection(conn, scope, connection_id)


# --- packs -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PackChange:
    """What ``enable_pack`` stored: the whole allowlist, and how it differs from before."""

    allowlist: dict[str, tuple[str, ...]]
    added: dict[str, tuple[str, ...]]
    dropped: dict[str, tuple[str, ...]]


def enable_pack(
    conn: sqlite3.Connection,
    scope: TenantScope,
    registry: Registry,
    pack: WorkPack,
    allow: Mapping[str, Iterable[str]],
    *,
    replace: bool = False,
) -> PackChange:
    """Enable ``pack`` for the tenant and add these values to its stored allowlist.

    By default the values join what is already stored, so allowing a new actor never
    drops an earlier one. With ``replace=True`` the allowlist becomes exactly these
    values. Each value must match its actor's ``allowlist.pattern``; every actor named
    must be in the pack. A stored value that no longer fits (its actor left the pack, or
    the manifest's pattern changed) is dropped and reported. An actor in the pack with
    no values stays enabled but can read nothing.
    """
    _require(scope, WRITE_OPERATIONS)
    requested: dict[str, tuple[str, ...]] = {}
    for actor_id, values in allow.items():
        if actor_id not in pack.actors:
            raise ValueError(f"actor {actor_id} is not in pack {pack.id}")
        actor = registry.actor(actor_id)
        if actor is None:
            raise ValueError(f"actor {actor_id} has no manifest")
        unique = tuple(dict.fromkeys(values))
        for value in unique:
            if not actor.manifest.allowlist.accepts(value):
                raise ValueError(
                    f"{actor_id} allowlist value does not match the manifest's "
                    f"{actor.manifest.allowlist.kind} pattern"
                )
        requested[actor_id] = unique
    with transaction(conn):
        before = _pack_allowlist(conn, scope, pack.id)
        merged: dict[str, list[str]] = {}
        if not replace:
            for actor_id, values in (before or {}).items():
                actor = registry.actor(actor_id) if actor_id in pack.actors else None
                kept = [v for v in values if actor and actor.manifest.allowlist.accepts(v)]
                if kept:
                    merged[actor_id] = kept
        for actor_id, values in requested.items():
            current = merged.setdefault(actor_id, [])
            current.extend(v for v in values if v not in current)
        for actor_id, values in merged.items():
            if len(values) > MAX_ALLOWLIST_VALUES:
                raise ValueError(f"too many allowlist values for {actor_id}")
        after = {k: tuple(v) for k, v in merged.items() if v}
        old = before or {}
        added = {
            k: new
            for k, v in after.items()
            if (new := tuple(x for x in v if x not in old.get(k, ())))
        }
        dropped = {
            k: gone
            for k, v in sorted(old.items())
            if (gone := tuple(x for x in v if x not in after.get(k, ())))
        }
        conn.execute(
            "DELETE FROM pack_enablements WHERE tenant_id = ? AND pack_id = ?",
            (scope.tenant_id, pack.id),
        )
        conn.execute(
            "INSERT INTO pack_enablements (tenant_id, pack_id, enabled_by, enabled_at)"
            " VALUES (?, ?, ?, ?)",
            (scope.tenant_id, pack.id, _actor_label(scope), utc_now()),
        )
        conn.executemany(
            "INSERT INTO pack_allowlist (tenant_id, pack_id, actor_id, value) VALUES (?, ?, ?, ?)",
            [
                (scope.tenant_id, pack.id, actor_id, value)
                for actor_id, values in after.items()
                for value in values
            ],
        )
        _journal_pack(conn, scope, pack.id, "enabled", before, after)
    return PackChange(allowlist=after, added=added, dropped=dropped)


def disable_pack(conn: sqlite3.Connection, scope: TenantScope, pack_id: str) -> bool:
    _require(scope, WRITE_OPERATIONS)
    with transaction(conn):
        before = _pack_allowlist(conn, scope, pack_id)
        cur = conn.execute(
            "DELETE FROM pack_enablements WHERE tenant_id = ? AND pack_id = ?",
            (scope.tenant_id, pack_id),
        )
        if cur.rowcount == 0:
            return False
        _journal_pack(conn, scope, pack_id, "disabled", before, {})
    return True


def _pack_allowlist(
    conn: sqlite3.Connection, scope: TenantScope, pack_id: str
) -> dict[str, tuple[str, ...]] | None:
    """The pack's current allowlist, or ``None`` if it is not enabled."""
    if not conn.execute(
        "SELECT 1 FROM pack_enablements WHERE tenant_id = ? AND pack_id = ?",
        (scope.tenant_id, pack_id),
    ).fetchone():
        return None
    grouped: dict[str, list[str]] = {}
    for r in conn.execute(
        "SELECT actor_id, value FROM pack_allowlist WHERE tenant_id = ? AND pack_id = ?"
        " ORDER BY actor_id, value",
        (scope.tenant_id, pack_id),
    ):
        grouped.setdefault(r["actor_id"], []).append(r["value"])
    return {k: tuple(v) for k, v in grouped.items()}


def _journal_pack(
    conn: sqlite3.Connection,
    scope: TenantScope,
    pack_id: str,
    change: str,
    before: Mapping[str, tuple[str, ...]] | None,
    after: Mapping[str, tuple[str, ...]],
) -> None:
    """Record an access-boundary change: counts in the summary, values in the payload."""
    journal.append_event(
        conn,
        scope,
        event_type="pack_changed",
        subject_ref=f"pack:{pack_id}",
        basis=f"pack:{uuid.uuid4().hex}",
        summary={
            "pack": pack_id,
            "change": change,
            "was_enabled": before is not None,
            "before": {k: len(v) for k, v in sorted((before or {}).items())},
            "after": {k: len(v) for k, v in sorted(after.items())},
        },
        actor=_actor_label(scope),
        payload={
            "before": {k: list(v) for k, v in sorted((before or {}).items())},
            "after": {k: sorted(v) for k, v in sorted(after.items())},
        },
    )


def enabled_packs(
    conn: sqlite3.Connection, scope: TenantScope
) -> dict[str, dict[str, frozenset[str]]]:
    """Map of pack ID to (actor ID to allowed values) for the tenant."""
    _require(scope, READ_OPERATIONS)
    packs: dict[str, dict[str, frozenset[str]]] = {
        r["pack_id"]: {}
        for r in conn.execute(
            "SELECT pack_id FROM pack_enablements WHERE tenant_id = ? ORDER BY pack_id",
            (scope.tenant_id,),
        )
    }
    grouped: dict[tuple[str, str], set[str]] = {}
    for r in conn.execute(
        "SELECT pack_id, actor_id, value FROM pack_allowlist WHERE tenant_id = ?",
        (scope.tenant_id,),
    ):
        grouped.setdefault((r["pack_id"], r["actor_id"]), set()).add(r["value"])
    for (pack_id, actor_id), values in grouped.items():
        packs.setdefault(pack_id, {})[actor_id] = frozenset(values)
    return packs


def enabled_actors(
    conn: sqlite3.Connection, scope: TenantScope, registry: Registry
) -> dict[str, frozenset[str]]:
    """Actors the tenant's enabled packs include, each with its combined allowlist."""
    result: dict[str, frozenset[str]] = {}
    for pack_id, allow in enabled_packs(conn, scope).items():
        pack = registry.pack(pack_id)
        if pack is None:  # a pack file removed after it was enabled: ignore it
            continue
        for actor_id in pack.actors:
            result[actor_id] = result.get(actor_id, frozenset()) | allow.get(actor_id, frozenset())
    return result
