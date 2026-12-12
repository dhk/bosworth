"""Application-owned authorization: who may do what in which tenant (design §5.4).

Sign-in (``bosworth.auth``) says who the caller is. This module decides what that
caller may do. A ``tenant_id`` in a request is untrusted input until ``authorize``
allows it, and only an allowed decision produces a ``TenantScope``, the capability
every store function requires.

* Principal is ``(issuer, subject)`` from the verified token only.
* Membership is read live on every call, so revoking it denies the next request even
  with the same token (AT-D6).
* Every denial raises the same ``access denied`` error whatever the cause; the cause
  goes to the audit record only. A denied request's tenant ID is not recorded, since
  it may be a probe for another tenant.
* Exactly one audit event per decision.

There are two ways to mint a scope: ``authorize`` for MCP callers, and
``operator_scope`` for the host CLI. The CLI runs on the host with direct access to
the database file, so it is not a remote principal; its actions are still scoped to
one tenant and audited under the ``bosworth:operator`` issuer, which no token can carry
because ``authorize`` trusts only the configured issuer.

Adapted from Experiment 005 (``dhk/computational-experiments``,
``experiments/005-multi-tenant-mcp/src/mcptenancy/policy.py`` at 401023e), with the
owner's agreement (decision D14). Changes: synchronous SQLite membership, roles mapped
to operations, tenant selection when ``tenant_id`` is omitted, the operator path and
correlation IDs.
"""

from __future__ import annotations

import getpass
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from mcp.server.mcpserver.exceptions import ToolError

from bosworth.audit import AuditEvent, AuditSink

# MCP operations (design §5.4, §7).
WORK_READ = "work:read"
CONTEXT_ASSEMBLE = "context:assemble"
CAPABILITIES_READ = "capabilities:read"
CONNECTIONS_READ = "connections:read"
MCP_OPERATIONS: frozenset[str] = frozenset(
    {WORK_READ, CONTEXT_ASSEMBLE, CAPABILITIES_READ, CONNECTIONS_READ}
)

# Host CLI operations. Never reachable through ``authorize``.
ADMIN_READ = "admin:read"
ADMIN_WRITE = "admin:write"
ADMIN_OPERATIONS: frozenset[str] = frozenset({ADMIN_READ, ADMIN_WRITE})

ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = {"owner": MCP_OPERATIONS}

OPERATOR_ISSUER = "bosworth:operator"
MAX_TENANT_ID_LENGTH = 64


@dataclass(frozen=True, slots=True)
class Principal:
    """A caller, keyed by (issuer, subject). A subject is unique only per issuer."""

    issuer: str
    subject: str


class MembershipStore(Protocol):
    """Source of truth for membership. Read on every decision, never cached here."""

    def active_roles(self, principal: Principal) -> dict[str, str]:
        """Map of tenant_id to role for the principal's unrevoked memberships."""
        ...


_MINT = object()


class TenantScope:
    """Proof that one principal was allowed one operation in one tenant.

    Only ``authorize`` and ``operator_scope`` construct it. Store functions take a
    scope, never a bare tenant ID, so no code path reaches tenant data without a
    recorded decision.
    """

    __slots__ = ("_operation", "_principal", "_tenant_id")

    def __init__(
        self, tenant_id: str, principal: Principal, operation: str, *, _token: object
    ) -> None:
        if _token is not _MINT:
            raise TypeError("TenantScope can only be issued by authorize() or operator_scope()")
        object.__setattr__(self, "_tenant_id", tenant_id)
        object.__setattr__(self, "_principal", principal)
        object.__setattr__(self, "_operation", operation)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("TenantScope is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("TenantScope is immutable")

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    @property
    def principal(self) -> Principal:
        return self._principal

    @property
    def operation(self) -> str:
        return self._operation

    def __reduce__(self) -> object:
        raise TypeError("TenantScope cannot be pickled or copied")

    def __repr__(self) -> str:
        return f"TenantScope(tenant_id={self._tenant_id!r}, operation={self._operation!r})"


class AccessDenied(ToolError):
    """Not authorized. One message for every cause, so callers cannot probe."""

    def __init__(self) -> None:
        super().__init__("access denied")


class InvalidArgument(ToolError):
    """Bad input. Names the field only (design §7.6)."""

    def __init__(self, field: str) -> None:
        self.field = field
        super().__init__(f"invalid_argument: {field}")


def authorize(
    *,
    principal: Principal | None,
    tenant_id: object,
    operation: str,
    trusted_issuer: str,
    store: MembershipStore,
    audit: AuditSink,
    correlation_id: str | None = None,
) -> TenantScope:
    """Allow or deny one MCP operation and record the decision. Fails closed.

    ``tenant_id`` may be ``None``: if the principal has exactly one active membership
    that tenant is used; with more than one the call fails with
    ``invalid_argument: tenant_id`` and no tenant list is disclosed.
    """
    reason = "ok"
    scope: TenantScope | None = None
    chosen: str | None = tenant_id if isinstance(tenant_id, str) else None
    invalid = False
    try:
        if principal is None:
            reason = "unauthenticated"
        elif operation not in MCP_OPERATIONS:
            reason = "unknown_operation"
        elif principal.issuer != trusted_issuer or not principal.subject:
            reason = "untrusted_issuer"
        elif tenant_id is not None and (
            not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > MAX_TENANT_ID_LENGTH
        ):
            reason = "bad_tenant_id"
            invalid = True
        else:
            roles = store.active_roles(principal)
            if tenant_id is None:
                if len(roles) == 1:
                    chosen = next(iter(roles))
                elif len(roles) > 1:
                    reason = "tenant_ambiguous"
                    invalid = True
                else:
                    reason = "not_permitted"
            if chosen is not None and not invalid:
                role = roles.get(chosen)
                if role is None:
                    reason = "not_permitted"
                elif operation in ROLE_PERMISSIONS.get(role, frozenset()):
                    scope = TenantScope(chosen, principal, operation, _token=_MINT)
                else:
                    reason = "not_permitted"
    except Exception:  # any failure to decide must deny
        reason = "store_error"
        scope = None
        invalid = False
    audit.emit(
        AuditEvent(
            operation=operation,
            decision="allow" if scope else "deny",
            reason=reason,
            issuer=principal.issuer if principal else None,
            subject=principal.subject if principal else None,
            # Record the tenant only on allow. A denied request may name another
            # tenant's ID; that value stays out of the audit trail (AT-D8).
            tenant_id=scope.tenant_id if scope else None,
            correlation_id=correlation_id,
        )
    )
    if scope is not None:
        return scope
    if invalid:
        raise InvalidArgument("tenant_id")
    raise AccessDenied


def operator_scope(
    *,
    tenant_id: str,
    operation: str,
    audit: AuditSink,
    actor: str | None = None,
) -> TenantScope:
    """Scope for a host CLI action on one tenant. Audited as an allow."""
    if operation not in ADMIN_OPERATIONS:
        raise ValueError(f"not an admin operation: {operation}")
    if not tenant_id or len(tenant_id) > MAX_TENANT_ID_LENGTH:
        raise ValueError("tenant_id is required")
    principal = Principal(OPERATOR_ISSUER, actor or getpass.getuser())
    audit.emit(
        AuditEvent(
            operation=operation,
            decision="allow",
            reason="operator",
            issuer=principal.issuer,
            subject=principal.subject,
            tenant_id=tenant_id,
        )
    )
    return TenantScope(tenant_id, principal, operation, _token=_MINT)
