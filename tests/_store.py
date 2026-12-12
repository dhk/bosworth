"""Helpers for store and policy tests: a migrated database with two tenants."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from bosworth.audit import MemoryAuditSink
from bosworth.policy import ADMIN_WRITE, Principal, TenantScope, authorize, operator_scope
from bosworth.store import repository
from bosworth.store.repository import SqliteMembershipStore

ISSUER = "https://auth.example.test"
ALICE = Principal(ISSUER, "user_alice")  # member of tenant A
BOB = Principal(ISSUER, "user_bob")  # member of tenant B


@dataclass
class World:
    conn: sqlite3.Connection
    audit: MemoryAuditSink
    tenant_a: str
    tenant_b: str

    def admin(self, tenant_id: str) -> TenantScope:
        return operator_scope(
            tenant_id=tenant_id, operation=ADMIN_WRITE, audit=self.audit, actor="tester"
        )

    def authorize(self, principal: Principal | None, tenant_id: object, operation: str):
        return authorize(
            principal=principal,
            tenant_id=tenant_id,
            operation=operation,
            trusted_issuer=ISSUER,
            store=SqliteMembershipStore(self.conn),
            audit=self.audit,
        )


def build_world(conn: sqlite3.Connection) -> World:
    audit = MemoryAuditSink()
    a = repository.create_tenant(conn, name="Tenant A", audit=audit, actor="tester")
    b = repository.create_tenant(conn, name="Tenant B", audit=audit, actor="tester")
    world = World(conn, audit, a.tenant_id, b.tenant_id)
    repository.add_member(
        conn, world.admin(a.tenant_id), issuer=ALICE.issuer, subject=ALICE.subject, role="owner"
    )
    repository.add_member(
        conn, world.admin(b.tenant_id), issuer=BOB.issuer, subject=BOB.subject, role="owner"
    )
    audit.events.clear()
    return world
