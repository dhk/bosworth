"""What each actor can do for a tenant, and how its connection stands (design §7.4, §7.5).

Capabilities come from the reviewed actor manifests; there is no separate capability
file, so a new actor adds its capabilities by adding its manifest (AT-D13). A
capability's status for a tenant is derived, in this order:

1. ``blocked_by_approval``: no pack the tenant has enabled includes the actor.
2. ``unavailable``: the actor's adapter is not installed, or its last check could not
   reach the provider.
3. ``awaiting_setup``: no active connection.
4. ``needs_reauth``: the credential has expired or the provider refused it.
5. ``available``: connected and the last check succeeded.

``connection_status`` runs a live check (the adapter's cheap authenticated call) for
any connection not checked in the last five minutes. The check gets the tenant's own
credential and an egress client bound to the actor's hosts; it never sees the
caller's inbound token (AT-D10).
"""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

from bosworth.actors.contract import AdapterContext, CheckResult
from bosworth.actors.egress import EgressClient, EgressFailed, TokenBucket
from bosworth.actors.registry import Actor, Registry
from bosworth.policy import TenantScope
from bosworth.store import connections as store
from bosworth.store.connections import Connection
from bosworth.vault import Vault, VaultError

log = logging.getLogger(__name__)

CHECK_INTERVAL = timedelta(minutes=5)
TOOL_DEADLINE_SECONDS = 25.0
MAX_INTENT = 200
_WORD = re.compile(r"[a-z0-9]{2,}")


@dataclass(slots=True)
class Services:
    """What the tools need beyond the request: shared for the server's lifetime."""

    db_path: str
    registry: Registry
    vault: Vault
    trusted_issuer: str
    transport: httpx.BaseTransport | None = None
    bucket: TokenBucket = field(default_factory=TokenBucket)
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    monotonic: Callable[[], float] = time.monotonic


def _setup_text(actor: Actor) -> str:
    return actor.manifest.credential.setup


def capability_status(
    actor: Actor, enabled: bool, connection: Connection | None, now: datetime
) -> tuple[str, str | None]:
    """Return ``(status, setup_step)`` for one actor's capabilities."""
    credential = actor.manifest.credential
    if not enabled:
        return "blocked_by_approval", (
            "No work pack this tenant has enabled includes this source. The operator "
            "enables one with: bosworth admin enable-pack"
        )
    if actor.adapter is None:
        return "unavailable", "This version of Bosworth does not include this source yet."
    if connection is None:
        return "awaiting_setup", credential.setup
    visible = connection.visible_status(now)
    if visible == "expired" or connection.status == "unauthorized":
        return "needs_reauth", credential.reconnect
    if connection.status == "unreachable":
        return "unavailable", None
    if connection.status == "ok":
        return "available", None
    return "awaiting_setup", "The connection has not been checked yet."


def _matches(intent: str | None, actor: Actor, text: str) -> bool:
    if not intent:
        return True
    words = set(_WORD.findall(intent.lower()))
    haystack = " ".join(
        [actor.manifest.id, actor.manifest.name, text, *actor.manifest.objects]
    ).lower()
    return any(word in haystack for word in words)


def list_capabilities(
    conn: sqlite3.Connection, scope: TenantScope, services: Services, intent: str | None
) -> dict[str, object]:
    enabled = store.enabled_actors(conn, scope, services.registry)
    now = services.now()
    out: list[dict[str, object]] = []
    for actor_id in sorted(services.registry.actors):
        actor = services.registry.actors[actor_id]
        connection = store.active_connection(conn, scope, actor_id)
        status, step = capability_status(actor, actor_id in enabled, connection, now)
        for cap in actor.manifest.capabilities:
            if not _matches(intent, actor, f"{cap.id} {cap.description}"):
                continue
            entry: dict[str, object] = {
                "id": cap.id,
                "description": cap.description,
                "provider": actor_id,
                "operations": list(cap.operations),
                "risk": cap.risk,
                "approval": cap.approval,
                "required_scopes": list(actor.manifest.credential.scopes),
                "status": status,
            }
            if step:
                entry["setup_step"] = step
            out.append(entry)
    return {"capabilities": out}


def check_due(connection: Connection, now: datetime) -> bool:
    last = store._parse(connection.last_checked_at)
    return last is None or now - last >= CHECK_INTERVAL


@contextmanager
def adapter_context(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    actor: Actor,
    connection: Connection,
    allowlist: frozenset[str],
    deadline: float,
) -> Iterator[AdapterContext | None]:
    """Everything an adapter call gets, or ``None`` if the credential cannot be opened.

    The context carries the tenant's own credential, an egress client bound to the
    actor's manifest hosts, and the allowlist from the tenant's enabled packs. Nothing
    from the inbound request is in it (AT-D10).
    """
    try:
        secret = store.open_credential(conn, scope, services.vault, connection.connection_id)
    except VaultError:
        log.warning("credential for a %s connection cannot be decrypted", actor.id)
        secret = None
    if secret is None:
        yield None
        return
    with EgressClient(
        tenant_id=scope.tenant_id,
        actor_id=actor.id,
        hosts=actor.manifest.egress_hosts,
        bucket=services.bucket,
        token_url=actor.manifest.credential.token_url,
        deadline=deadline,
        transport=services.transport,
        clock=services.monotonic,
    ) as http:
        yield AdapterContext(
            tenant_id=scope.tenant_id,
            connection_id=connection.connection_id,
            actor_id=actor.id,
            allowlist_kind=actor.manifest.allowlist.kind,
            allowlist=allowlist,
            credential=secret,
            http=http,
        )


def run_check(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    actor: Actor,
    connection: Connection,
    allowlist: frozenset[str],
    deadline: float,
) -> Connection:
    """Call the adapter's check and store the outcome. Never raises for source failure."""
    adapter = actor.adapter
    if adapter is None:
        return connection
    # Read before the check: if a reconnect lands meanwhile, record_check sees a
    # different revision and discards this result.
    revision = store.credential_revision(conn, scope, connection.connection_id)
    with adapter_context(conn, scope, services, actor, connection, allowlist, deadline) as ctx:
        if ctx is None:
            result = CheckResult("unauthorized")
        else:
            try:
                result = adapter.check(ctx)  # type: ignore[attr-defined]
                if not isinstance(result, CheckResult):
                    raise TypeError("adapter check returned the wrong type")
            except EgressFailed:
                result = CheckResult("unreachable")
            except Exception:
                log.exception("%s check failed", actor.id)
                result = CheckResult("unreachable")
    updated = store.record_check(
        conn, scope, connection.connection_id, result, credential_revision=revision
    )
    return updated or connection


def _connection_entry(
    connection: Connection, actor: Actor | None, now: datetime
) -> dict[str, object]:
    visible = connection.visible_status(now)
    entry: dict[str, object] = {
        "connection_id": connection.connection_id,
        "provider": connection.provider,
        "status": visible,
        "last_checked_at": connection.last_checked_at,
        "last_ok_at": connection.last_ok_at,
        "scopes": list(connection.scopes),
    }
    if connection.expires_at:
        entry["expires_at"] = connection.expires_at
    step: str | None = None
    if actor is None:
        step = "This source is no longer in Bosworth's manifests."
    elif visible in ("expired", "expiring") or connection.status == "unauthorized":
        step = actor.manifest.credential.reconnect
    elif visible == "error" and actor.adapter is None:
        step = "This version of Bosworth does not include this source yet."
    elif visible == "error" and connection.status == "unreachable":
        step = "The source could not be reached at the last check; Bosworth will try again."
    elif visible == "error":
        step = "The connection has not been checked yet."
    if step:
        entry["next_step"] = step
    return entry


def connection_status(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    connection_id: str | None,
) -> dict[str, object] | None:
    """Status for one connection, or all of them. ``None`` if the ID is not this tenant's."""
    deadline = services.monotonic() + TOOL_DEADLINE_SECONDS
    registry = services.registry
    enabled = store.enabled_actors(conn, scope, registry)
    now = services.now()
    if connection_id is not None:
        found = store.get_connection(conn, scope, connection_id)
        if found is None:
            return None
        chosen = [found]
    else:
        chosen = store.list_connections(conn, scope)

    entries: list[dict[str, object]] = []
    for connection in chosen:
        actor = registry.actor(connection.provider)
        if (
            actor is not None
            and connection.revoked_at is None
            and actor.adapter is not None
            and check_due(connection, now)
            and services.monotonic() < deadline
        ):
            if not store.claim_check(
                conn, scope, connection.connection_id, now=now, interval=CHECK_INTERVAL
            ):
                # Another call is checking it, or just did: report what is stored.
                connection = (
                    store.get_connection(conn, scope, connection.connection_id) or connection
                )
                entries.append(_connection_entry(connection, actor, now))
                continue
            connection = run_check(
                conn,
                scope,
                services,
                actor,
                connection,
                enabled.get(actor.id, frozenset()),
                deadline,
            )
            now = services.now()
        entries.append(_connection_entry(connection, actor, now))

    if connection_id is None:
        connected = {c.provider for c in chosen}
        for actor_id in sorted(enabled):
            actor = registry.actor(actor_id)
            if actor is None or actor_id in connected:
                continue
            entries.append(
                {
                    "connection_id": None,
                    "provider": actor_id,
                    "status": "not_configured",
                    "last_checked_at": None,
                    "last_ok_at": None,
                    "scopes": list(actor.manifest.credential.scopes),
                    "next_step": actor.manifest.credential.setup,
                }
            )
    return {"connections": entries}
