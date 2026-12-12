"""authorize(), TenantScope minting and membership revocation (design §5.4, AT-D6)."""

from __future__ import annotations

import pickle

import pytest

from bosworth.audit import MemoryAuditSink
from bosworth.policy import (
    ADMIN_READ,
    ADMIN_WRITE,
    CAPABILITIES_READ,
    MCP_OPERATIONS,
    OPERATOR_ISSUER,
    WORK_READ,
    AccessDenied,
    InvalidArgument,
    Principal,
    TenantScope,
    authorize,
    operator_scope,
)
from bosworth.store import repository
from tests._store import ALICE, BOB, ISSUER


def test_member_is_allowed_each_mcp_operation_in_own_tenant(world):
    for operation in sorted(MCP_OPERATIONS):
        scope = world.authorize(ALICE, world.tenant_a, operation)
        assert scope.tenant_id == world.tenant_a
        assert scope.principal == ALICE
        assert scope.operation == operation
    assert [e.decision for e in world.audit.events] == ["allow"] * len(MCP_OPERATIONS)


def test_single_membership_selects_tenant_when_omitted(world):
    assert world.authorize(ALICE, None, WORK_READ).tenant_id == world.tenant_a


def test_several_memberships_without_tenant_id_is_invalid_argument(world):
    repository.add_member(
        world.conn, world.admin(world.tenant_b), issuer=ISSUER, subject=ALICE.subject, role="owner"
    )
    with pytest.raises(InvalidArgument, match=r"^invalid_argument: tenant_id$") as exc:
        world.authorize(ALICE, None, WORK_READ)
    # No tenant list is disclosed.
    assert world.tenant_a not in str(exc.value) and world.tenant_b not in str(exc.value)
    assert world.audit.events[-1].reason == "tenant_ambiguous"


@pytest.mark.parametrize(
    ("principal", "tenant", "operation", "reason"),
    [
        (None, "A", WORK_READ, "unauthenticated"),
        (ALICE, "B", WORK_READ, "not_permitted"),
        (ALICE, "tn_does_not_exist", WORK_READ, "not_permitted"),
        (Principal("https://evil.example.test", ALICE.subject), "A", WORK_READ, "untrusted_issuer"),
        (Principal(ISSUER, ""), "A", WORK_READ, "untrusted_issuer"),
        (Principal(OPERATOR_ISSUER, "root"), "A", WORK_READ, "untrusted_issuer"),
        (ALICE, "A", ADMIN_WRITE, "unknown_operation"),
        (ALICE, "A", "work:write", "unknown_operation"),
        (Principal(ISSUER, "user_nobody"), None, WORK_READ, "not_permitted"),
    ],
)
def test_denials_are_identical_and_audited(world, principal, tenant, operation, reason):
    tenant_id = {"A": world.tenant_a, "B": world.tenant_b}.get(tenant, tenant)
    with pytest.raises(AccessDenied) as exc:
        world.authorize(principal, tenant_id, operation)
    assert str(exc.value) == "access denied"
    event = world.audit.events[-1]
    assert (event.decision, event.reason) == ("deny", reason)
    assert event.tenant_id is None  # a denied request's tenant is not recorded
    assert len(world.audit.events) == 1


@pytest.mark.parametrize("bad", ["", "x" * 65, 123, ["tn"], {"t": 1}])
def test_malformed_tenant_id_is_invalid_argument(world, bad):
    with pytest.raises(InvalidArgument, match="tenant_id"):
        world.authorize(ALICE, bad, WORK_READ)
    assert world.audit.events[-1].reason == "bad_tenant_id"


def test_store_failure_denies(world):
    class Broken:
        def active_roles(self, principal):
            raise RuntimeError("database is locked")

    audit = MemoryAuditSink()
    with pytest.raises(AccessDenied):
        authorize(
            principal=ALICE,
            tenant_id=world.tenant_a,
            operation=WORK_READ,
            trusted_issuer=ISSUER,
            store=Broken(),
            audit=audit,
        )
    assert [(e.decision, e.reason) for e in audit.events] == [("deny", "store_error")]


def test_correlation_id_is_recorded(world):
    authorize(
        principal=ALICE,
        tenant_id=world.tenant_a,
        operation=CAPABILITIES_READ,
        trusted_issuer=ISSUER,
        store=repository.SqliteMembershipStore(world.conn),
        audit=world.audit,
        correlation_id="corr-1",
    )
    assert world.audit.events[-1].correlation_id == "corr-1"


def test_scope_cannot_be_forged_or_copied(world):
    with pytest.raises(TypeError):
        TenantScope(world.tenant_a, ALICE, WORK_READ, _token=object())
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    with pytest.raises(TypeError):
        pickle.dumps(scope)
    with pytest.raises(AttributeError):
        scope.tenant_id = world.tenant_b  # type: ignore[misc]


def test_scope_backing_fields_cannot_be_changed_or_deleted(world):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    for name, value in (
        ("_tenant_id", world.tenant_b),
        ("_operation", "admin:write"),
        ("_principal", ALICE),
        ("extra", 1),
    ):
        with pytest.raises(AttributeError):
            setattr(scope, name, value)
    for name in ("_tenant_id", "_operation", "_principal"):
        with pytest.raises(AttributeError):
            delattr(scope, name)
    assert (scope.tenant_id, scope.operation) == (world.tenant_a, WORK_READ)


def test_at_d6_revoked_membership_denies_next_call_with_same_principal(world):
    # Same verified principal (same token) on both calls.
    assert world.authorize(ALICE, world.tenant_a, WORK_READ)
    assert repository.revoke_member(
        world.conn, world.admin(world.tenant_a), issuer=ALICE.issuer, subject=ALICE.subject
    )
    with pytest.raises(AccessDenied):
        world.authorize(ALICE, world.tenant_a, WORK_READ)
    last = world.audit.events[-1]
    assert (last.decision, last.reason, last.subject) == ("deny", "not_permitted", ALICE.subject)


def test_restored_membership_allows_again(world):
    admin = world.admin(world.tenant_a)
    repository.revoke_member(world.conn, admin, issuer=ALICE.issuer, subject=ALICE.subject)
    assert repository.add_member(
        world.conn, admin, issuer=ALICE.issuer, subject=ALICE.subject, role="owner"
    )
    assert world.authorize(ALICE, world.tenant_a, WORK_READ).tenant_id == world.tenant_a


def test_operator_scope_is_admin_only_and_audited(world):
    scope = operator_scope(
        tenant_id=world.tenant_a, operation=ADMIN_READ, audit=world.audit, actor="ops"
    )
    assert scope.principal == Principal(OPERATOR_ISSUER, "ops")
    event = world.audit.events[-1]
    assert (event.operation, event.decision, event.tenant_id) == (
        ADMIN_READ,
        "allow",
        world.tenant_a,
    )
    with pytest.raises(ValueError, match="not an admin operation"):
        operator_scope(tenant_id=world.tenant_a, operation=WORK_READ, audit=world.audit)
    with pytest.raises(ValueError, match="tenant_id"):
        operator_scope(tenant_id="", operation=ADMIN_READ, audit=world.audit)


def test_operator_issuer_cannot_be_made_a_member(world):
    with pytest.raises(ValueError, match="operator issuer"):
        repository.add_member(
            world.conn,
            world.admin(world.tenant_a),
            issuer=OPERATOR_ISSUER,
            subject="root",
            role="owner",
        )


def test_mcp_scopes_cannot_change_membership_or_seed_work(world):
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    with pytest.raises(PermissionError):
        repository.add_member(world.conn, scope, issuer=ISSUER, subject=BOB.subject, role="owner")
    with pytest.raises(PermissionError):
        repository.revoke_member(world.conn, scope, issuer=ISSUER, subject=ALICE.subject)
    with pytest.raises(PermissionError):
        repository.create_work(world.conn, scope, title="x")
    with pytest.raises(PermissionError):
        repository.list_members(world.conn, scope)
