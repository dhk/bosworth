"""Operator CLI: ``bosworth admin …`` (design §4, decision D10).

Runs on the host against the database file, never over MCP, so every MCP tool stays
read-only. Each action is scoped to one tenant through ``policy.operator_scope`` and
audited under the ``bosworth:operator`` issuer with the local user name.

The database path comes from ``--db`` or ``BOSWORTH_DB_PATH``. ``migrate`` creates the
file (mode 0600) if needed; every other command needs an existing, migrated database.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sqlite3
import sys
from pathlib import Path

from bosworth.audit import AUDIT_RETENTION_DAYS, SqliteAuditSink, prune_audit
from bosworth.policy import ADMIN_READ, ADMIN_WRITE, ROLE_PERMISSIONS, operator_scope
from bosworth.store import repository
from bosworth.store.db import StoreError, connect, latest_version, migrate, schema_version

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def add_parser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    admin = sub.add_parser("admin", help="operator commands (run on the host)")
    admin.add_argument(
        "--db", help="database file (default: $BOSWORTH_DB_PATH)", default=None, metavar="PATH"
    )
    cmds = admin.add_subparsers(dest="admin_command", required=True)

    cmds.add_parser("migrate", help="create or upgrade the database schema")

    p = cmds.add_parser("add-tenant", help="create a tenant")
    p.add_argument("--name", required=True)

    cmds.add_parser("list-tenants", help="list tenants")

    p = cmds.add_parser("add-member", help="grant a principal a role in a tenant")
    p.add_argument("--tenant", required=True)
    p.add_argument("--issuer", required=True, help="exactly as in BOSWORTH_ISSUER")
    p.add_argument("--subject", required=True, help="the token's sub claim")
    p.add_argument("--role", default="owner", choices=sorted(ROLE_PERMISSIONS))

    p = cmds.add_parser("revoke-member", help="revoke a principal's membership")
    p.add_argument("--tenant", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--subject", required=True)

    p = cmds.add_parser("list-members", help="list a tenant's members")
    p.add_argument("--tenant", required=True)

    p = cmds.add_parser("add-work", help="seed a work item")
    p.add_argument("--tenant", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--request-uuid", action="append", default=[], dest="request_uuids")
    p.add_argument("--label", action="append", default=[], dest="labels")

    p = cmds.add_parser("prune-audit", help="delete audit records past retention")
    p.add_argument("--days", type=int, default=AUDIT_RETENTION_DAYS)


def _fail(message: str, code: int = EXIT_FAILED) -> int:
    print(f"bosworth admin: {message}", file=sys.stderr)
    return code


def _open(path: str, *, create: bool) -> sqlite3.Connection:
    if not create and not Path(path).is_file():
        raise StoreError(f"no database at {path}; run 'bosworth admin migrate' first")
    conn = connect(path)
    if not create:
        current, latest = schema_version(conn), latest_version()
        if current != latest:
            conn.close()
            raise StoreError(
                f"database schema is version {current}, this Bosworth needs {latest};"
                " run 'bosworth admin migrate'"
            )
    return conn


def run(args: argparse.Namespace) -> int:
    path = args.db or os.environ.get("BOSWORTH_DB_PATH", "").strip()
    if not path:
        return _fail("no database: pass --db or set BOSWORTH_DB_PATH", EXIT_USAGE)
    command: str = args.admin_command
    actor = getpass.getuser()
    try:
        conn = _open(path, create=command == "migrate")
    except StoreError as exc:
        return _fail(str(exc))
    try:
        audit = SqliteAuditSink(conn)
        return _dispatch(conn, audit, actor, command, args)
    except (StoreError, ValueError, sqlite3.IntegrityError) as exc:
        return _fail(str(exc))
    finally:
        conn.close()


def _dispatch(
    conn: sqlite3.Connection,
    audit: SqliteAuditSink,
    actor: str,
    command: str,
    args: argparse.Namespace,
) -> int:
    if command == "migrate":
        applied = migrate(conn)
        version = schema_version(conn)
        if applied:
            print(f"migrated to schema version {version} (applied {applied})")
        else:
            print(f"schema already at version {version}")
        return EXIT_OK

    if command == "add-tenant":
        tenant = repository.create_tenant(conn, name=args.name, audit=audit, actor=actor)
        print(tenant.tenant_id)
        return EXIT_OK

    if command == "list-tenants":
        for tenant in repository.list_tenants(conn):
            print(f"{tenant.tenant_id}\t{tenant.name}\t{tenant.created_at}")
        return EXIT_OK

    if command == "prune-audit":
        removed = prune_audit(conn, retention_days=args.days)
        print(f"removed {removed} audit records older than {args.days} days")
        return EXIT_OK

    known = {t.tenant_id for t in repository.list_tenants(conn)}
    if args.tenant not in known:
        return _fail(f"no tenant {args.tenant}")

    if command == "list-members":
        scope = operator_scope(
            tenant_id=args.tenant, operation=ADMIN_READ, audit=audit, actor=actor
        )
        for m in repository.list_members(conn, scope):
            state = f"revoked {m.revoked_at}" if m.revoked_at else "active"
            print(f"{m.issuer}\t{m.subject}\t{m.role}\t{state}")
        return EXIT_OK

    scope = operator_scope(tenant_id=args.tenant, operation=ADMIN_WRITE, audit=audit, actor=actor)
    if command == "add-member":
        changed = repository.add_member(
            conn, scope, issuer=args.issuer, subject=args.subject, role=args.role
        )
        print("member added" if changed else "already a member")
        return EXIT_OK
    if command == "revoke-member":
        changed = repository.revoke_member(conn, scope, issuer=args.issuer, subject=args.subject)
        if not changed:
            return _fail("no active membership for that principal")
        print("membership revoked")
        return EXIT_OK
    if command == "add-work":
        identifiers = [("request_uuid", v) for v in args.request_uuids]
        identifiers += [("label", v) for v in args.labels]
        item = repository.create_work(conn, scope, title=args.title, identifiers=identifiers)
        print(item.work_id)
        return EXIT_OK
    return _fail(f"unknown command {command}", EXIT_USAGE)
