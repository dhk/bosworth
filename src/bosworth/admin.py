"""Operator CLI: ``bosworth admin …`` (design §4, decision D10).

Runs on the host against the database file, never over MCP, so every MCP tool stays
read-only. Each action is scoped to one tenant through ``policy.operator_scope`` and
audited under the ``bosworth:operator`` issuer with the local user name. Commands with
no tenant (``migrate``, ``list-tenants``, ``prune-audit``, ``audit-tail``, ``backup``)
and refused or failed commands are audited too, with a reason code and no request
values (design §10).

The database path comes from ``--db`` or ``BOSWORTH_DB_PATH``. ``migrate`` creates the
file (mode 0600) if needed; every other command needs an existing, migrated database.

Sources (PR 4): ``connect`` reads the credential from standard input (never from an
argument, which would show in the process list and shell history) and seals it with
the vault key from ``--vault-key``, ``BOSWORTH_VAULT_KEY_FILE`` or
``$CREDENTIALS_DIRECTORY/bosworth-vault-key``. ``enable-pack`` adds to the tenant's
allowlist for a work pack, one ``--allow actor=value`` per project, folder or
repository; values already stored stay. ``--replace`` makes the allowlist exactly the
values given and prints the ones it removed.

Backups (PR 5): ``backup`` seals a snapshot into ``--to`` (default
``$BOSWORTH_BACKUP_DIR``, else ``backups`` beside the database) and keeps the newest
``--keep`` (14). ``restore BACKUP`` writes into ``--db``, which must not exist yet, so a
restore never overwrites a live database; the runbook swaps files with the service
stopped. Both need the vault key, like ``connect``.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

from bosworth.actors.manifest import ManifestError
from bosworth.actors.registry import load_registry
from bosworth.audit import AUDIT_RETENTION_DAYS, AuditEvent, SqliteAuditSink, prune_audit
from bosworth.backup import DEFAULT_KEEP, BackupError, create_backup, prune, restore_backup
from bosworth.config import VAULT_CREDENTIAL_NAME
from bosworth.policy import (
    ADMIN_READ,
    ADMIN_WRITE,
    OPERATOR_ISSUER,
    ROLE_PERMISSIONS,
    operator_scope,
)
from bosworth.store import connections, repository
from bosworth.store.db import (
    StoreError,
    connect,
    latest_version,
    migrate,
    schema_version,
    transaction,
)
from bosworth.vault import MAX_SECRET_BYTES, Secret, Vault, VaultError, load_key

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

    p = cmds.add_parser("connect", help="store a source credential (read from stdin)")
    p.add_argument("--tenant", required=True)
    p.add_argument("--actor", required=True, help="actor ID, e.g. todoist")
    p.add_argument("--vault-key", default=None, metavar="PATH")

    p = cmds.add_parser("disconnect", help="delete a source credential and revoke it")
    p.add_argument("--tenant", required=True)
    p.add_argument("--connection", required=True)

    p = cmds.add_parser("list-connections", help="list a tenant's source connections")
    p.add_argument("--tenant", required=True)

    p = cmds.add_parser("enable-pack", help="enable a work pack with its allowlist")
    p.add_argument("--tenant", required=True)
    p.add_argument("--pack", required=True)
    p.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="ACTOR=VALUE",
        help="allowed project, folder or repository; repeat",
    )
    p.add_argument(
        "--replace",
        action="store_true",
        help="make the allowlist exactly these values instead of adding to it",
    )

    p = cmds.add_parser("disable-pack", help="disable a work pack for a tenant")
    p.add_argument("--tenant", required=True)
    p.add_argument("--pack", required=True)

    p = cmds.add_parser("list-packs", help="list a tenant's enabled packs and allowlists")
    p.add_argument("--tenant", required=True)

    p = cmds.add_parser("prune-audit", help="delete audit records past retention")
    p.add_argument("--days", type=int, default=AUDIT_RETENTION_DAYS)

    p = cmds.add_parser("audit-tail", help="show the newest audit records, newest first")
    p.add_argument("--limit", type=int, default=20)

    p = cmds.add_parser("backup", help="write an encrypted backup and prune old ones")
    p.add_argument("--to", default=None, metavar="DIR", help="default: $BOSWORTH_BACKUP_DIR")
    p.add_argument("--keep", type=int, default=DEFAULT_KEEP)
    p.add_argument("--vault-key", default=None, metavar="PATH")

    p = cmds.add_parser("restore", help="restore a backup into --db, which must not exist")
    p.add_argument("backup", metavar="BACKUP")
    p.add_argument("--vault-key", default=None, metavar="PATH")


class CommandRefused(Exception):
    """An operator request Bosworth will not carry out, with an audit reason code."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


_PLACEHOLDER_MARKS = ("...", "\u2026", "<", ">")


def _new_member(issuer: str, subject: str) -> tuple[str, str]:
    """Check an ``add-member`` principal before it is stored.

    Policy matches the token's ``iss`` and ``sub`` exactly, so a row holding a value
    copied from a template (``user_...``) or a different issuer can never match and only
    shows up later as ``deny not_permitted``. When ``BOSWORTH_ISSUER`` is set (the admin
    wrapper loads the service environment) the issuer must be that one, and is stored in
    exactly its configured form. ``revoke-member`` is not checked, so old rows can go.
    """
    for name, value in (("issuer", issuer), ("subject", subject)):
        if any(mark in value for mark in _PLACEHOLDER_MARKS):
            raise CommandRefused(
                f"{name} {value!r} looks like a placeholder; use the full value", "placeholder"
            )
    parsed = urlsplit(issuer)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise CommandRefused("issuer must be a URL such as https://auth.example", "bad_issuer")
    configured = os.environ.get("BOSWORTH_ISSUER", "").strip()
    if configured:
        if issuer.rstrip("/") != configured.rstrip("/"):
            raise CommandRefused(
                f"issuer is not this service's BOSWORTH_ISSUER ({configured})", "wrong_issuer"
            )
        issuer = configured
    return issuer, subject


def _fail(message: str, code: int = EXIT_FAILED) -> int:
    print(f"bosworth admin: {message}", file=sys.stderr)
    return code


def _operation(command: str) -> str:
    return "admin:" + command.replace("-", "_")


def _emit(audit: SqliteAuditSink, actor: str, command: str, *, decision: str, reason: str) -> None:
    """Record a host CLI action that has no tenant scope of its own (design §10)."""
    audit.emit(
        AuditEvent(
            operation=_operation(command),
            decision=decision,
            reason=reason,
            issuer=OPERATOR_ISSUER,
            subject=actor,
        )
    )


def _failure_reason(exc: BaseException) -> str:
    if isinstance(exc, CommandRefused):
        return exc.reason
    if isinstance(exc, ValueError):
        return "invalid_argument"
    if isinstance(exc, sqlite3.IntegrityError):
        return "conflict"
    if isinstance(exc, ManifestError):
        return "manifest_error"
    if isinstance(exc, VaultError):
        return "vault_error"
    if isinstance(exc, BackupError):
        return "backup_error"
    return "store_error"


def _audit_failure(
    conn: sqlite3.Connection, audit: SqliteAuditSink, actor: str, command: str, exc: Exception
) -> None:
    """Audit a refused or failed command. Holds no request values, only a reason code.

    Best effort: if the database itself is the problem (locked, wrong schema), the
    message on stderr is the only record and the original error is what the operator
    needs to see.
    """
    try:
        if schema_version(conn) != latest_version():
            return
        _emit(audit, actor, command, decision="deny", reason=_failure_reason(exc))
    except sqlite3.Error:
        pass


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


def _vault_key_path(explicit: str | None) -> str:
    path = explicit or os.environ.get("BOSWORTH_VAULT_KEY_FILE", "").strip()
    if not path and os.environ.get("CREDENTIALS_DIRECTORY"):
        path = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], VAULT_CREDENTIAL_NAME)
    if not path:
        raise CommandRefused(
            "no vault key: pass --vault-key or set BOSWORTH_VAULT_KEY_FILE", "no_vault_key"
        )
    return path


def _read_secret() -> Secret:
    """The credential from standard input; prompted without echo on a terminal."""
    if sys.stdin.isatty():
        raw = getpass.getpass("credential (input hidden): ")
    else:
        raw = sys.stdin.read(MAX_SECRET_BYTES + 1)
    raw = raw.strip()
    if not raw:
        raise CommandRefused("no credential on standard input", "invalid_argument")
    if len(raw.encode("utf-8")) > MAX_SECRET_BYTES:
        raise CommandRefused("credential is too large", "invalid_argument")
    return Secret(raw)


def _parse_allow(items: list[str]) -> dict[str, list[str]]:
    allow: dict[str, list[str]] = {}
    for item in items:
        actor_id, sep, value = item.partition("=")
        if not sep or not actor_id or not value:
            raise CommandRefused("--allow takes ACTOR=VALUE", "invalid_argument")
        allow.setdefault(actor_id.strip(), []).append(value.strip())
    return allow


def run(args: argparse.Namespace) -> int:
    path = args.db or os.environ.get("BOSWORTH_DB_PATH", "").strip()
    if not path:
        return _fail("no database: pass --db or set BOSWORTH_DB_PATH", EXIT_USAGE)
    command: str = args.admin_command
    actor = getpass.getuser()
    if command == "restore":
        return _restore(path, actor, args)
    try:
        conn = _open(path, create=command == "migrate")
    except (StoreError, OSError, sqlite3.Error) as exc:
        return _fail(str(exc))
    try:
        audit = SqliteAuditSink(conn)
        try:
            return _dispatch(conn, audit, actor, command, args)
        except (
            CommandRefused,
            StoreError,
            ValueError,
            OSError,
            sqlite3.Error,
            ManifestError,
            VaultError,
            BackupError,
        ) as exc:
            _audit_failure(conn, audit, actor, command, exc)
            return _fail(str(exc))
    finally:
        conn.close()


def _backup_dir(explicit: str | None, db_path: str) -> Path:
    chosen = explicit or os.environ.get("BOSWORTH_BACKUP_DIR", "").strip()
    return Path(chosen) if chosen else Path(db_path).parent / "backups"


def path_of(conn: sqlite3.Connection) -> str:
    """The main database file of ``conn``."""
    for _seq, name, file in conn.execute("PRAGMA database_list"):
        if name == "main":
            return str(file)
    raise StoreError("database has no main file")


def _restore(path: str, actor: str, args: argparse.Namespace) -> int:
    """Restore into a database path that does not exist yet, then migrate and audit."""
    try:
        key = load_key(_vault_key_path(args.vault_key))
        version = restore_backup(Path(args.backup), Path(path), key)
        conn = _open(path, create=True)
    except (CommandRefused, BackupError, VaultError, StoreError, OSError, sqlite3.Error) as exc:
        return _fail(str(exc))
    try:
        applied = migrate(conn)
        _emit(SqliteAuditSink(conn), actor, "restore", decision="allow", reason="operator")
    except (StoreError, sqlite3.Error) as exc:
        return _fail(str(exc))
    finally:
        conn.close()
    note = f", migrated {applied}" if applied else ""
    print(f"restored schema version {version} into {path}{note}")
    return EXIT_OK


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
        _emit(audit, actor, command, decision="allow", reason="operator")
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
        _emit(audit, actor, command, decision="allow", reason="operator")
        for tenant in repository.list_tenants(conn):
            print(f"{tenant.tenant_id}\t{tenant.name}\t{tenant.created_at}")
        return EXIT_OK

    if command == "audit-tail":
        # Audit rows hold no request values or secrets (design §10). Shows denials with
        # no tenant too: that is how the first sign-in's (iss, sub) is found (runbook).
        if not 1 <= args.limit <= 1000:
            raise CommandRefused("--limit must be between 1 and 1000", "invalid_argument")
        rows = conn.execute(
            "SELECT at, decision, reason, operation, issuer, subject, tenant_id"
            " FROM audit_events ORDER BY at DESC, rowid DESC LIMIT ?",
            (args.limit,),
        ).fetchall()
        _emit(audit, actor, command, decision="allow", reason="operator")
        for row in rows:
            print("\t".join("-" if v is None else str(v) for v in row))
        return EXIT_OK

    if command == "backup":
        if args.keep < 1:
            raise CommandRefused("--keep must be at least 1", "invalid_argument")
        key = load_key(_vault_key_path(args.vault_key))
        dest = _backup_dir(args.to, path_of(conn))
        written = create_backup(conn, dest, key)
        removed = prune(dest, args.keep)
        _emit(audit, actor, command, decision="allow", reason="operator")
        print(f"wrote {written}; removed {len(removed)} older backups")
        return EXIT_OK

    if command == "prune-audit":
        # Pruning and its own record commit together, so the deletion is never silent.
        with transaction(conn):
            removed = prune_audit(conn, retention_days=args.days)
            _emit(audit, actor, command, decision="allow", reason="operator")
        print(f"removed {removed} audit records older than {args.days} days")
        return EXIT_OK

    known = {t.tenant_id for t in repository.list_tenants(conn)}
    if args.tenant not in known:
        raise CommandRefused(f"no tenant {args.tenant}", "unknown_tenant")

    if command in ("list-members", "list-connections", "list-packs"):
        scope = operator_scope(
            tenant_id=args.tenant, operation=ADMIN_READ, audit=audit, actor=actor
        )
        if command == "list-members":
            for m in repository.list_members(conn, scope):
                state = f"revoked {m.revoked_at}" if m.revoked_at else "active"
                print(f"{m.issuer}\t{m.subject}\t{m.role}\t{state}")
        elif command == "list-connections":
            for c in connections.list_connections(conn, scope, include_revoked=True):
                print(
                    f"{c.connection_id}\t{c.provider}\t{c.status}\t"
                    f"checked {c.last_checked_at or '-'}\texpires {c.expires_at or '-'}"
                )
        else:
            for pack_id, allow in connections.enabled_packs(conn, scope).items():
                for actor_id in sorted(allow) or ["-"]:
                    values = ",".join(sorted(allow.get(actor_id, ()))) or "-"
                    print(f"{pack_id}\t{actor_id}\t{values}")
        return EXIT_OK

    if command == "connect":
        # Read everything that can fail before minting a write scope.
        registry = load_registry()
        target = registry.actor(args.actor)
        if target is None:
            raise CommandRefused(f"no actor {args.actor}", "unknown_actor")
        vault = Vault(load_key(_vault_key_path(args.vault_key)))
        secret = _read_secret()
        # An adapter may say what is wrong with the credential's shape (never its
        # value), so a bad paste fails here and not at the first check.
        validate = getattr(target.adapter, "validate_credential", None)
        problem = validate(secret) if callable(validate) else None
        if problem:
            raise CommandRefused(f"credential refused: {problem}", "invalid_argument")
        scope = operator_scope(
            tenant_id=args.tenant, operation=ADMIN_WRITE, audit=audit, actor=actor
        )
        connection, replaced = connections.connect_source(
            conn, scope, vault, registry, actor_id=args.actor, secret=secret
        )
        print(f"{connection.connection_id}\t{'credential replaced' if replaced else 'connected'}")
        return EXIT_OK

    if command in ("enable-pack", "disable-pack"):
        registry = load_registry()
        pack = registry.pack(args.pack)
        if pack is None and command == "enable-pack":
            raise CommandRefused(f"no pack {args.pack}", "unknown_pack")
        allow = _parse_allow(args.allow) if command == "enable-pack" else {}
        scope = operator_scope(
            tenant_id=args.tenant, operation=ADMIN_WRITE, audit=audit, actor=actor
        )
        if pack is None:  # disable-pack for a pack the registry no longer ships
            if not connections.disable_pack(conn, scope, args.pack):
                return _fail("that pack is not enabled")
            print("pack disabled")
            return EXIT_OK
        if command == "disable-pack":
            if not connections.disable_pack(conn, scope, pack.id):
                return _fail("that pack is not enabled")
            print("pack disabled")
            return EXIT_OK
        change = connections.enable_pack(conn, scope, registry, pack, allow, replace=args.replace)
        missing = [a for a in pack.actors if not change.allowlist.get(a)]
        print(f"pack {pack.id} enabled")
        if change.dropped:
            gone = ", ".join(f"{a}={v}" for a, vs in change.dropped.items() for v in vs)
            print(f"removed from the allowlist: {gone}")
        if missing:
            print(f"no allowlist values for: {', '.join(missing)} (they can read nothing)")
        return EXIT_OK

    scope = operator_scope(tenant_id=args.tenant, operation=ADMIN_WRITE, audit=audit, actor=actor)
    if command == "add-member":
        issuer, subject = _new_member(args.issuer, args.subject)
        changed = repository.add_member(conn, scope, issuer=issuer, subject=subject, role=args.role)
        print("member added" if changed else "already a member")
        return EXIT_OK
    if command == "revoke-member":
        changed = repository.revoke_member(conn, scope, issuer=args.issuer, subject=args.subject)
        if not changed:
            return _fail("no active membership for that principal")
        print("membership revoked")
        return EXIT_OK
    if command == "disconnect":
        if not connections.disconnect_source(conn, scope, args.connection):
            return _fail("no active connection with that ID in this tenant")
        print("disconnected; credential deleted")
        return EXIT_OK
    if command == "add-work":
        identifiers = [("request_uuid", v) for v in args.request_uuids]
        identifiers += [("label", v) for v in args.labels]
        item = repository.create_work(conn, scope, title=args.title, identifiers=identifiers)
        print(item.work_id)
        return EXIT_OK
    return _fail(f"unknown command {command}", EXIT_USAGE)
