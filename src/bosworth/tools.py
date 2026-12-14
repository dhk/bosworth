"""The MCP tools: ``list_capabilities`` and ``get_connection_status`` (PR 4),
``find_work`` and ``get_work_trail`` (PR 7, design §7.1 and §7.2), and
``assemble_context`` (PR 10, design §7.3).

Every call: identity from the verified token only, ``authorize`` against live
membership (one audit event per decision, which also checks ``tenant_id``), then
argument checks and work under the returned scope. Every
tool is read only towards the sources. Errors follow design §7.6: ``access denied`` for every
authorization failure and for a connection that is absent or another tenant's,
``invalid_argument: <field>`` for bad input, and ``internal_error`` with a correlation
ID for anything else, whose detail goes only to the (scrubbed) server log.

Each call opens its own SQLite connection: tools run on worker threads and a
connection must not cross threads.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from typing import Any

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from bosworth import assembler, capabilities, resolver
from bosworth.audit import SqliteAuditSink
from bosworth.capabilities import MAX_INTENT, Services
from bosworth.policy import (
    CAPABILITIES_READ,
    CONNECTIONS_READ,
    CONTEXT_ASSEMBLE,
    WORK_READ,
    AccessDenied,
    InvalidArgument,
    Principal,
    TenantScope,
    authorize,
)
from bosworth.store.db import connect
from bosworth.store.repository import SqliteMembershipStore

log = logging.getLogger(__name__)

MAX_CONNECTION_ID = 64
MAX_WORK_ID = 64
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=True)


def _principal() -> Principal | None:
    access = get_access_token()
    if access is None:
        return None
    issuer = (access.claims or {}).get("iss")
    if not isinstance(issuer, str) or not access.subject:
        return None
    return Principal(issuer, str(access.subject))


def _text_arg(name: str, value: object, limit: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise InvalidArgument(name)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise InvalidArgument(name)
    return value


def _run[T](
    services: Services,
    principal: Principal | None,
    tenant_id: object,
    operation: str,
    work: Callable[[Any, TenantScope], T],
) -> T:
    correlation_id = f"req_{uuid.uuid4().hex[:16]}"
    try:
        conn = connect(services.db_path)
    except Exception:
        log.exception("database open failed [%s]", correlation_id)
        raise ToolError(f"internal_error: {correlation_id}") from None
    try:
        scope = authorize(
            principal=principal,
            tenant_id=tenant_id,
            operation=operation,
            trusted_issuer=services.trusted_issuer,
            store=SqliteMembershipStore(conn),
            audit=SqliteAuditSink(conn),
            correlation_id=correlation_id,
        )
        return work(conn, scope)
    except (AccessDenied, InvalidArgument):
        raise
    except Exception:
        log.exception("%s failed [%s]", operation, correlation_id)
        raise ToolError(f"internal_error: {correlation_id}") from None
    finally:
        conn.close()


def register_tools(server: MCPServer, services: Services) -> None:
    @server.tool(
        name="list_capabilities",
        title="List capabilities",
        description=(
            "List what Bosworth can read for you and whether each source is ready. "
            "Optional intent (up to 200 characters) filters by keyword. Nothing is "
            "installed or granted by this call."
        ),
        annotations=READ_ONLY,
    )
    async def list_capabilities(
        intent: str | None = None, tenant_id: str | None = None
    ) -> dict[str, Any]:
        principal = _principal()

        def work(conn: Any, scope: TenantScope) -> dict[str, Any]:
            text = _text_arg("intent", intent, MAX_INTENT)
            return capabilities.list_capabilities(conn, scope, services, text)

        return await anyio.to_thread.run_sync(
            lambda: _run(services, principal, tenant_id, CAPABILITIES_READ, work)
        )

    @server.tool(
        name="get_connection_status",
        title="Get connection status",
        description=(
            "Show how each source connection stands: connected, expiring, expired, "
            "revoked, error or not configured, with the next step when one is needed. "
            "Never returns credential material."
        ),
        annotations=READ_ONLY,
    )
    async def get_connection_status(
        connection_id: str | None = None, tenant_id: str | None = None
    ) -> dict[str, Any]:
        principal = _principal()

        def work(conn: Any, scope: TenantScope) -> dict[str, Any]:
            wanted = _text_arg("connection_id", connection_id, MAX_CONNECTION_ID)
            result = capabilities.connection_status(conn, scope, services, wanted)
            if result is None:
                raise AccessDenied  # absent and other-tenant IDs read the same (AT-D7)
            return result

        return await anyio.to_thread.run_sync(
            lambda: _run(services, principal, tenant_id, CONNECTIONS_READ, work)
        )

    @server.tool(
        name="find_work",
        title="Find work",
        description=(
            "Find the work a request UUID, response UUID, source link or title text "
            "refers to (query, up to 500 characters). Returns registered work with the "
            "evidence for each match, hits in the connected sources that no work holds "
            "yet, each source's status, and whether the match is ambiguous. A title "
            "match is only ever a candidate."
        ),
        annotations=READ_ONLY,
    )
    async def find_work(query: str, limit: int = 5, tenant_id: str | None = None) -> dict[str, Any]:
        principal = _principal()

        def work(conn: Any, scope: TenantScope) -> dict[str, Any]:
            text = _text_arg("query", query, resolver.MAX_QUERY)
            if not text or not text.strip():
                raise InvalidArgument("query")
            if isinstance(limit, bool) or not isinstance(limit, int):
                raise InvalidArgument("limit")
            if not 1 <= limit <= resolver.MAX_LIMIT:
                raise InvalidArgument("limit")
            return resolver.find_work(conn, scope, services, text, limit)

        return await anyio.to_thread.run_sync(
            lambda: _run(services, principal, tenant_id, WORK_READ, work)
        )

    @server.tool(
        name="get_work_trail",
        title="Get work trail",
        description=(
            "Recover a work item's trail across the connected sources: its artifacts "
            "with current state and freshness, how they relate, its stages, what is "
            "missing, and what needs you. refresh is if_stale (default), always or never."
        ),
        annotations=READ_ONLY,
    )
    async def get_work_trail(
        work_id: str, refresh: str = "if_stale", tenant_id: str | None = None
    ) -> dict[str, Any]:
        principal = _principal()

        def work(conn: Any, scope: TenantScope) -> dict[str, Any]:
            wanted = _text_arg("work_id", work_id, MAX_WORK_ID)
            if not wanted:
                raise InvalidArgument("work_id")
            if refresh not in resolver.REFRESH_MODES:
                raise InvalidArgument("refresh")
            result = resolver.work_trail(conn, scope, services, wanted, refresh)
            if result is None:
                raise AccessDenied  # absent and other-tenant IDs read the same
            return result

        return await anyio.to_thread.run_sync(
            lambda: _run(services, principal, tenant_id, WORK_READ, work)
        )

    @server.tool(
        name="assemble_context",
        title="Assemble context",
        description=(
            "Build a cited, budgeted text packet for picking a work item back up "
            "(purpose resume, review or handoff; budget_tokens 500 to 8000, default 2000). "
            "It lists what changed since the last packet, what needs you, the trail with "
            "numbered source links, and what is unresolved. It does not change your "
            "native memory."
        ),
        annotations=READ_ONLY,
    )
    async def assemble_context(
        work_id: str,
        purpose: str = "resume",
        budget_tokens: int = assembler.DEFAULT_BUDGET,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        principal = _principal()

        def work(conn: Any, scope: TenantScope) -> dict[str, Any]:
            wanted = _text_arg("work_id", work_id, MAX_WORK_ID)
            if not wanted:
                raise InvalidArgument("work_id")
            if purpose not in assembler.PURPOSES:
                raise InvalidArgument("purpose")
            if isinstance(budget_tokens, bool) or not isinstance(budget_tokens, int):
                raise InvalidArgument("budget_tokens")
            if not assembler.MIN_BUDGET <= budget_tokens <= assembler.MAX_BUDGET:
                raise InvalidArgument("budget_tokens")
            result = assembler.assemble_context(
                conn, scope, services, wanted, purpose, budget_tokens
            )
            if result is None:
                raise AccessDenied  # absent and other-tenant IDs read the same
            return result

        return await anyio.to_thread.run_sync(
            lambda: _run(services, principal, tenant_id, CONTEXT_ASSEMBLE, work)
        )
