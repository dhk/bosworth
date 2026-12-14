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


def _audit_rows(db):
    conn = sqlite3.connect(db)
    try:
        return [
            tuple(r)
            for r in conn.execute(
                "SELECT operation, decision, reason, issuer, subject, tenant_id"
                " FROM audit_events ORDER BY rowid"
            )
        ]
    finally:
        conn.close()


def test_tenantless_commands_are_audited(db, capsys):
    assert run(db, capsys, "list-tenants")[0] == 0
    assert run(db, capsys, "prune-audit")[0] == 0
    rows = _audit_rows(db)
    ops = [(r[0], r[1], r[2], r[3], r[5]) for r in rows]
    assert ops == [
        ("admin:migrate", "allow", "operator", "bosworth:operator", None),
        ("admin:list_tenants", "allow", "operator", "bosworth:operator", None),
        ("admin:prune_audit", "allow", "operator", "bosworth:operator", None),
    ]
    assert all(r[4] for r in rows)  # the local user name


def test_prune_keeps_its_own_record(db, capsys):
    conn = sqlite3.connect(db)
    conn.execute("UPDATE audit_events SET at = '2000-01-01T00:00:00Z'")
    conn.commit()
    conn.close()
    code, out, _ = run(db, capsys, "prune-audit", "--days", "1")
    assert code == 0 and out.startswith("removed 1 audit records")
    assert [r[0] for r in _audit_rows(db)] == ["admin:prune_audit"]


def test_validation_failure_is_audited_without_request_values(db, capsys):
    code, _, err = run(db, capsys, "add-tenant", "--name", "   ")
    assert code == 1 and "name must be" in err
    last = _audit_rows(db)[-1]
    assert last[:4] == ("admin:add_tenant", "deny", "invalid_argument", "bosworth:operator")
    assert last[5] is None


def test_unknown_tenant_is_audited_without_the_requested_id(db, capsys):
    code, _, err = run(db, capsys, "list-members", "--tenant", "tn_probe")
    assert code == 1 and "no tenant" in err
    last = _audit_rows(db)[-1]
    assert last[:3] == ("admin:list_members", "deny", "unknown_tenant")
    assert "tn_probe" not in repr(_audit_rows(db))


def test_padded_subject_is_refused_and_audited(db, capsys):
    _, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    code, _, err = run(
        db,
        capsys,
        "add-member",
        "--tenant",
        tenant,
        "--issuer",
        "https://auth.example.test",
        "--subject",
        " user_1 ",
    )
    assert code == 1 and "whitespace" in err
    assert _audit_rows(db)[-1][:3] == ("admin:add_member", "deny", "invalid_argument")


def test_database_errors_are_reported_without_a_traceback(db, capsys, monkeypatch):
    from bosworth.store import repository

    def locked(conn):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(repository, "list_tenants", locked)
    code, _, err = run(db, capsys, "list-members", "--tenant", "tn_x")
    assert code == 1 and err == "bosworth admin: database is locked"
    assert _audit_rows(db)[-1][:3] == ("admin:list_members", "deny", "store_error")


def test_unopenable_database_is_reported_without_a_traceback(tmp_path, capsys):
    folder = tmp_path / "a-directory"
    folder.mkdir()
    assert main(["admin", "--db", str(folder), "migrate"]) == 1
    assert capsys.readouterr().err.startswith("bosworth admin: ")


# --- connections and packs (PR 4) ---------------------------------------------------


@pytest.fixture
def tenant(db, capsys, tmp_path, monkeypatch):
    from tests.conftest import write_vault_key

    key = tmp_path / "vault-key"
    write_vault_key(key)
    monkeypatch.setenv("BOSWORTH_VAULT_KEY_FILE", str(key))
    _, tenant_id, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    return tenant_id


def feed_stdin(monkeypatch, text):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def test_connect_reads_the_credential_from_stdin(db, tenant, capsys, monkeypatch):
    feed_stdin(monkeypatch, "cli-credential-value\n")
    code, out, _ = run(db, capsys, "connect", "--tenant", tenant, "--actor", "todoist")
    connection_id, state = out.split("\t")
    assert code == 0 and connection_id.startswith("cn_") and state == "connected"
    feed_stdin(monkeypatch, "rotated-credential-value\n")
    code, out, _ = run(db, capsys, "connect", "--tenant", tenant, "--actor", "todoist")
    assert out == f"{connection_id}\tcredential replaced"
    code, out, _ = run(db, capsys, "list-connections", "--tenant", tenant)
    assert out.startswith(f"{connection_id}\ttodoist\tunchecked\t")
    raw = db.read_bytes() + b"".join(p.read_bytes() for p in db.parent.glob("b.db-*"))
    assert b"cli-credential-value" not in raw and b"rotated-credential-value" not in raw
    assert run(db, capsys, "disconnect", "--tenant", tenant, "--connection", connection_id)[:2] == (
        0,
        "disconnected; credential deleted",
    )
    code, _, err = run(db, capsys, "disconnect", "--tenant", tenant, "--connection", connection_id)
    assert code == 1 and "no active connection" in err
    rows = sqlite3.connect(db).execute("SELECT COUNT(*) FROM credentials").fetchone()[0]
    assert rows == 0


def test_connect_refusals(db, tenant, capsys, monkeypatch):
    feed_stdin(monkeypatch, "x")
    code, _, err = run(db, capsys, "connect", "--tenant", tenant, "--actor", "nope")
    assert code == 1 and "no actor nope" in err
    feed_stdin(monkeypatch, "   \n")
    code, _, err = run(db, capsys, "connect", "--tenant", tenant, "--actor", "todoist")
    assert code == 1 and "no credential" in err
    monkeypatch.delenv("BOSWORTH_VAULT_KEY_FILE")
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    feed_stdin(monkeypatch, "secret")
    code, _, err = run(db, capsys, "connect", "--tenant", tenant, "--actor", "todoist")
    assert code == 1 and "no vault key" in err
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM connections").fetchone()[0] == 0


def test_connect_refuses_a_github_credential_of_the_wrong_shape(db, tenant, capsys, monkeypatch):
    from tests._github import CREDENTIAL, INSTALLATION_ID

    feed_stdin(monkeypatch, f"not-an-app-id\n{INSTALLATION_ID}\nkey\nkey\n")
    code, _, err = run(db, capsys, "connect", "--tenant", tenant, "--actor", "github")
    assert code == 1 and "credential refused: the first line must be the app ID" in err
    assert INSTALLATION_ID not in err
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM connections").fetchone()[0] == 0
    feed_stdin(monkeypatch, CREDENTIAL + "\n")
    code, out, _ = run(db, capsys, "connect", "--tenant", tenant, "--actor", "github")
    assert code == 0 and out.endswith("\tconnected")


def test_connect_reads_a_drive_key_file_as_it_is(db, tenant, capsys, monkeypatch):
    from tests._drive import KEY_ID, key_file

    feed_stdin(monkeypatch, key_file(type="authorized_user"))
    code, _, err = run(db, capsys, "connect", "--tenant", tenant, "--actor", "drive")
    assert code == 1 and 'credential refused: expected a JSON key whose "type"' in err
    assert KEY_ID not in err and "PRIVATE" not in err
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM connections").fetchone()[0] == 0
    feed_stdin(monkeypatch, key_file() + "\n")
    code, out, _ = run(db, capsys, "connect", "--tenant", tenant, "--actor", "drive")
    assert code == 0 and out.endswith("\tconnected")


def test_pack_commands(db, tenant, capsys):
    args = ("enable-pack", "--tenant", tenant, "--pack", "agent-coordination")
    code, out, _ = run(db, capsys, *args, "--allow", "todoist=abc123")
    assert code == 0
    assert out.splitlines() == [
        "pack agent-coordination enabled",
        "no allowlist values for: drive, github (they can read nothing)",
    ]
    code, out, _ = run(db, capsys, "list-packs", "--tenant", tenant)
    assert out == "agent-coordination\ttodoist\tabc123"
    code, _, err = run(db, capsys, *args, "--allow", "todoist=not valid!")
    assert code == 1 and "pattern" in err
    code, _, err = run(db, capsys, *args, "--allow", "todoist")
    assert code == 1 and "ACTOR=VALUE" in err
    code, _, err = run(db, capsys, "enable-pack", "--tenant", tenant, "--pack", "nope")
    assert code == 1 and "no pack nope" in err
    # the refused calls left the earlier allowlist in place
    assert (
        run(db, capsys, "list-packs", "--tenant", tenant)[1]
        == "agent-coordination\ttodoist\tabc123"
    )
    disable = ("disable-pack", "--tenant", tenant, "--pack", "agent-coordination")
    # a second --allow adds to the list; --replace starts over and names what it drops
    code, out, _ = run(db, capsys, *args, "--allow", "github=dhk/bosworth")
    assert code == 0 and out.splitlines() == [
        "pack agent-coordination enabled",
        "no allowlist values for: drive (they can read nothing)",
    ]
    assert run(db, capsys, "list-packs", "--tenant", tenant)[1].splitlines() == [
        "agent-coordination\tgithub\tdhk/bosworth",
        "agent-coordination\ttodoist\tabc123",
    ]
    code, out, _ = run(db, capsys, *args, "--replace", "--allow", "todoist=def456")
    assert code == 0 and out.splitlines() == [
        "pack agent-coordination enabled",
        "removed from the allowlist: github=dhk/bosworth, todoist=abc123",
        "no allowlist values for: drive, github (they can read nothing)",
    ]
    assert (
        run(db, capsys, "list-packs", "--tenant", tenant)[1]
        == "agent-coordination\ttodoist\tdef456"
    )
    assert run(db, capsys, *disable)[:2] == (0, "pack disabled")
    code, _, err = run(db, capsys, *disable)
    assert code == 1 and "not enabled" in err
    assert run(db, capsys, "list-packs", "--tenant", tenant)[1] == ""


def test_audit_tail_shows_newest_first_with_principal(db, capsys):
    from bosworth.store.db import connect

    conn = connect(db)
    SqliteAuditSink(conn).emit(
        AuditEvent(
            operation="tools/call",
            decision="deny",
            reason="not_a_member",
            issuer="https://auth.example.test",
            subject="user_first",
        )
    )
    conn.close()
    code, out, _ = run(db, capsys, "audit-tail", "--limit", "5")
    assert code == 0
    first = out.splitlines()[0].split("\t")
    assert first[1:] == [
        "deny",
        "not_a_member",
        "tools/call",
        "https://auth.example.test",
        "user_first",
        "-",
    ]
    # The read itself is audited; it shows up first next time.
    _, out, _ = run(db, capsys, "audit-tail", "--limit", "1")
    assert out.split("\t")[3] == "admin:audit_tail"


@pytest.mark.parametrize("limit", ["0", "1001"])
def test_audit_tail_limit_is_bounded(db, capsys, limit):
    code, _, err = run(db, capsys, "audit-tail", "--limit", limit)
    assert code == 1 and "--limit" in err


@pytest.mark.parametrize(
    ("issuer", "subject"),
    [
        ("https://auth.example.test", "user_..."),
        ("https://auth.example.test", "user_…"),
        ("https://auth.example.test", "<subject>"),
        ("https://auth.example.test", " user_1"),
        ("https://auth.example.test", ""),
        ("https://AUTHKIT...", "user_1"),
        ("auth.example.test", "user_1"),
    ],
)
def test_add_member_refuses_placeholders_and_malformed_values(db, capsys, issuer, subject):
    _, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    member = ("--tenant", tenant, "--issuer", issuer, "--subject", subject)
    code, out, err = run(db, capsys, "add-member", *member)
    assert code != 0 and out == ""
    assert "placeholder" in err or "issuer" in err or "subject" in err
    assert run(db, capsys, "list-members", "--tenant", tenant)[1] == ""


def test_add_member_refuses_an_issuer_other_than_the_configured_one(db, capsys, monkeypatch):
    _, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    monkeypatch.setenv("BOSWORTH_ISSUER", "https://auth.example.test")
    wrong = ("--tenant", tenant, "--issuer", "https://other.example.test", "--subject", "user_1")
    code, _, err = run(db, capsys, "add-member", *wrong)
    assert code != 0 and "BOSWORTH_ISSUER" in err
    right = ("--tenant", tenant, "--issuer", "https://auth.example.test/", "--subject", "user_1")
    assert run(db, capsys, "add-member", *right)[:2] == (0, "member added")
    # stored exactly as configured, without the trailing slash typed above
    assert run(db, capsys, "list-members", "--tenant", tenant)[1].startswith(
        "https://auth.example.test\tuser_1\t"
    )


def test_revoke_member_still_removes_a_placeholder_row(db, capsys):
    """The first deploy stored ``user_...``; revoke must still be able to remove it."""
    _, tenant, _ = run(db, capsys, "add-tenant", "--name", "pilot")
    code, _, err = run(
        db,
        capsys,
        "revoke-member",
        "--tenant",
        tenant,
        "--issuer",
        "https://auth.example.test",
        "--subject",
        "user_...",
    )
    # nothing to revoke here, but the value reached the lookup instead of being refused
    assert code != 0
    assert err == "bosworth admin: no active membership for that principal"
