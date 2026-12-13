"""Database opening and migrations (design §8)."""

from __future__ import annotations

import os
import stat

import pytest

from bosworth.store import db
from bosworth.store.db import StoreError, connect, migrate, open_store, schema_version, transaction


def test_new_database_is_owner_only_wal_with_foreign_keys(tmp_path):
    path = tmp_path / "b.db"
    conn = open_store(path)
    try:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert schema_version(conn) == db.latest_version()
    finally:
        conn.close()


def test_migrate_is_idempotent(tmp_path):
    conn = open_store(tmp_path / "b.db")
    try:
        assert migrate(conn) == []
    finally:
        conn.close()


def test_missing_directory_is_refused(tmp_path):
    with pytest.raises(StoreError, match="directory does not exist"):
        connect(tmp_path / "nope" / "b.db")


def test_newer_schema_is_refused(tmp_path):
    conn = open_store(tmp_path / "b.db")
    conn.execute(f"PRAGMA user_version = {db.latest_version() + 1}")
    try:
        with pytest.raises(StoreError, match="newer than this Bosworth"):
            migrate(conn)
    finally:
        conn.close()


def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    bad = (*db.MIGRATIONS, (99, "CREATE TABLE ok_table (x TEXT) STRICT; THIS IS NOT SQL;"))
    monkeypatch.setattr(db, "MIGRATIONS", bad)
    conn = connect(tmp_path / "b.db")
    try:
        with pytest.raises(Exception, match="syntax error"):
            migrate(conn)
        assert not conn.in_transaction
        assert schema_version(conn) == bad[-2][0]
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        assert "ok_table" not in names
    finally:
        conn.close()


def test_strict_tables_reject_wrong_types(conn):
    with pytest.raises(Exception, match="cannot store"):
        conn.execute(
            "INSERT INTO audit_events (audit_id, at, operation, decision, reason,"
            " transport_status) VALUES ('a', 'now', 'op', 'deny', 'r', 'not a number')"
        )


def test_foreign_keys_are_enforced(conn):
    with pytest.raises(Exception, match="FOREIGN KEY"):
        conn.execute(
            "INSERT INTO work_items (work_id, tenant_id, title, created_by_principal, created_at)"
            " VALUES ('wk_1', 'tn_missing', 't', 'p', 'now')"
        )


def test_transaction_rolls_back_and_nests(conn):
    conn.execute("CREATE TABLE t (x INTEGER) STRICT")
    with pytest.raises(RuntimeError), transaction(conn):
        conn.execute("INSERT INTO t VALUES (1)")
        with transaction(conn):
            conn.execute("INSERT INTO t VALUES (2)")
        raise RuntimeError
    assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0
    with transaction(conn):
        conn.execute("INSERT INTO t VALUES (3)")
        with pytest.raises(RuntimeError), transaction(conn):
            conn.execute("INSERT INTO t VALUES (4)")
            raise RuntimeError
    assert [r[0] for r in conn.execute("SELECT x FROM t")] == [3]
    assert not conn.in_transaction
