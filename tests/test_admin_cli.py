"""Operator CLI (`bosworth admin …`) and durable audit (design §4, §10)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from bosworth.__main__ import main
from bosworth.audit import AuditEvent, SqliteAuditSink, prune_audit


@pytest.fixture
def db(tmp_path, monkeypatch):
    # The admin CLI needs no issuer configuration; make sure none leaks in.
    for name in ("BOSWORTH_ENV", "BOSWORTH_ISSUER", "BOSWORTH_RESOURCE_URL", "BOSWORTH_DB_PATH"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "b.db"
    assert main(["admin", "--db", str(path), "migrate"]) == 0
    return path


def run(db, capsys, *args):
    code = main(["admin", "--db", str(db), *args])
    out = capsys.readouterr()
    return code, out.out.strip(), out.err.strip()


def test_full_operator_flow(db, capsys):
    code, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    assert code == 0 and tenant.startswith("tn_")
    member = ("--tenant", tenant, "--issuer", "https://auth.example.test", "--subject", "user_1")
    assert run(db, capsys, "add-member", *member)[:2] == (0, "member added")
    assert run(db, capsys, "add-member", *member)[:2] == (0, "already a member")
    code, out, _ = run(db, capsys, "list-members", "--tenant", tenant)
    assert out == "https://auth.example.test\tuser_1\towner\tactive"
    code, work, _ = run(
        db,
        capsys,
        "add-work",
        "--tenant",
        tenant,
        "--title",
        "Exp 005",
        "--request-uuid",
        "6e8f2b9a-4c71-48d3-a527-3b90f1c6e248",
        "--label",
        "exp-005",
    )
    assert code == 0 and work.startswith("wk_")
    assert run(db, capsys, "revoke-member", *member)[:2] == (0, "membership revoked")
    code, _, err = run(db, capsys, "revoke-member", *member)
    assert code == 1 and "no active membership" in err

    conn = sqlite3.connect(db)
    try:
        audit = conn.execute("SELECT issuer, operation, decision FROM audit_events").fetchall()
        assert audit and {row[0] for row in audit} == {"bosworth:operator"}
        assert {row[2] for row in audit} == {"allow"}
        types = [r[0] for r in conn.execute("SELECT type FROM journal_events ORDER BY rowid")]
        assert types == ["membership_changed", "work_seeded", "membership_changed"]
    finally:
        conn.close()


def test_duplicate_request_uuid_is_refused(db, capsys):
    _, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    args = ("add-work", "--tenant", tenant, "--title", "t", "--request-uuid", "u-1")
    assert run(db, capsys, *args)[0] == 0
    code, _, err = run(db, capsys, *args)
    assert code == 1 and "already used" in err
    count = sqlite3.connect(db).execute("SELECT COUNT(*) FROM work_items").fetchone()[0]
    assert count == 1  # the failed seed left nothing behind


def test_unknown_tenant_is_refused(db, capsys):
    code, _, err = run(db, capsys, "list-members", "--tenant", "tn_nope")
    assert code == 1 and "no tenant" in err


def test_missing_database_is_refused_without_creating_it(tmp_path, capsys):
    path = tmp_path / "absent.db"
    assert main(["admin", "--db", str(path), "list-tenants"]) == 1
    assert "run 'bosworth admin migrate' first" in capsys.readouterr().err
    assert not path.exists()


def test_db_path_is_required(monkeypatch, capsys):
    monkeypatch.delenv("BOSWORTH_DB_PATH", raising=False)
    assert main(["admin", "list-tenants"]) == 2
    assert "BOSWORTH_DB_PATH" in capsys.readouterr().err


def test_db_path_from_environment(db, monkeypatch, capsys):
    monkeypatch.setenv("BOSWORTH_DB_PATH", str(db))
    assert main(["admin", "list-tenants"]) == 0


def test_out_of_date_schema_is_refused(db, capsys):
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version = 0")
    conn.close()
    code, _, err = run(db, capsys, "list-tenants")
    assert code == 1 and "run 'bosworth admin migrate'" in err


def test_bad_input_is_refused_cleanly(db, capsys):
    code, _, err = run(db, capsys, "add-tenant", "--name", "   ")
    assert code == 1 and "name must be" in err


def test_sqlite_audit_sink_and_pruning(conn):
    sink = SqliteAuditSink(conn)
    now = datetime(2027, 1, 1, tzinfo=UTC)
    old = (now - timedelta(days=181)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent = (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sink.emit(AuditEvent(operation="work:read", decision="deny", reason="x", at=old))
    sink.emit(
        AuditEvent(
            operation="work:read",
            decision="allow",
            reason="ok",
            at=recent,
            correlation_id="c1",
            transport_status=200,
        )
    )
    with pytest.raises(ValueError):
        sink.emit(AuditEvent(operation="work:read", decision="maybe", reason="x"))
    assert prune_audit(conn, now=now) == 1
    rows = conn.execute("SELECT decision, correlation_id, transport_status FROM audit_events")
    assert [tuple(r) for r in rows] == [("allow", "c1", 200)]
    with pytest.raises(ValueError):
        prune_audit(conn, retention_days=0)


def test_prune_audit_command(db, capsys):
    code, out, _ = run(db, capsys, "prune-audit", "--days", "180")
    assert code == 0 and out.startswith("removed 0 audit records")
