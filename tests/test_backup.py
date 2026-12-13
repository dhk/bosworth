"""Encrypted backups and restore (design §10 Backups, D5): AT-F4 and its parts."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from bosworth.__main__ import main
from bosworth.actors.registry import load_registry
from bosworth.backup import (
    MAGIC,
    BackupError,
    backup_key,
    create_backup,
    prune,
    restore_backup,
)
from bosworth.policy import CONNECTIONS_READ, WORK_READ
from bosworth.store import connections, journal, repository
from bosworth.store.db import open_store
from bosworth.vault import Secret, Vault, load_key
from tests._store import ALICE, World, build_world
from tests.conftest import write_vault_key
from tests.test_journal import _ingest

REQUEST_UUID = "6e8f2b9a-4c71-48d3-a527-3b90f1c6e248"


def _canary() -> str:
    # Built at run time so no credential-shaped literal sits in the repository.
    return "backup-canary-" + os.urandom(8).hex()


@pytest.fixture
def key_file(tmp_path) -> Path:
    return Path(write_vault_key(tmp_path / "vault-key"))


@pytest.fixture
def env(monkeypatch, key_file):
    for name in ("BOSWORTH_DB_PATH", "BOSWORTH_BACKUP_DIR", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BOSWORTH_VAULT_KEY_FILE", str(key_file))


def _populate(path: Path, key: bytes, secret: str):
    """A live database with a work item, journal events and a sealed credential."""
    conn = open_store(path)
    world = build_world(conn)
    item = repository.create_work(
        conn,
        world.admin(world.tenant_a),
        title="Exp 005",
        identifiers=[("request_uuid", REQUEST_UUID)],
    )
    scope = world.authorize(ALICE, world.tenant_a, WORK_READ)
    _ingest(conn, scope, item.work_id)
    connection, _ = connections.connect_source(
        conn,
        world.admin(world.tenant_a),
        Vault(key),
        load_registry(),
        actor_id="todoist",
        secret=Secret(secret),
    )
    facts = {
        "item": item,
        "sources": repository.list_work_sources(conn, scope, item.work_id),
        "events": journal.count_events(conn, scope),
        "connection_id": connection.connection_id,
        "world": world,
    }
    return conn, facts


def test_at_f4_restore_into_fresh_path_passes_at_e3(tmp_path, env, key_file, capsys):
    live = tmp_path / "live.db"
    key = load_key(key_file)
    secret = _canary()
    conn, facts = _populate(live, key, secret)
    conn.close()
    backups = tmp_path / "backups"
    backups.mkdir()

    assert main(["admin", "--db", str(live), "backup", "--to", str(backups)]) == 0
    [sealed] = list(backups.iterdir())
    assert oct(sealed.stat().st_mode & 0o777) == "0o600"
    raw = sealed.read_bytes()
    assert raw.startswith(MAGIC)
    assert b"SQLite format 3" not in raw and secret.encode() not in raw  # encrypted
    assert b"Exp 005" not in raw

    fresh = tmp_path / "restored" / "bosworth.db"
    fresh.parent.mkdir()
    capsys.readouterr()
    assert main(["admin", "--db", str(fresh), "restore", str(sealed)]) == 0
    assert "restored schema version" in capsys.readouterr().out
    assert oct(fresh.stat().st_mode & 0o777) == "0o600"

    # AT-E3 against the restored file: same work ID, sources and journal count.
    conn = open_store(fresh)
    try:
        old = facts["world"]
        world = World(conn, old.audit, old.tenant_a, old.tenant_b)
        scope = world.authorize(ALICE, old.tenant_a, WORK_READ)
        item = facts["item"]
        assert repository.get_work(conn, scope, item.work_id) == item
        assert repository.find_work_by_identifier(conn, scope, REQUEST_UUID) == [item]
        assert repository.list_work_sources(conn, scope, item.work_id) == facts["sources"]
        assert journal.count_events(conn, scope) == facts["events"]
        _ingest(conn, scope, item.work_id)  # still idempotent after restore
        assert journal.count_events(conn, scope) == facts["events"]
        # The sealed source credential still opens with the same vault key.
        read = world.authorize(ALICE, old.tenant_a, CONNECTIONS_READ)
        opened = connections.open_credential(conn, read, Vault(key), facts["connection_id"])
        assert opened is not None and opened.reveal() == secret
        operations = [r[0] for r in conn.execute("SELECT operation FROM audit_events")]
        assert "admin:restore" in operations
    finally:
        conn.close()


def test_restore_refuses_an_existing_target(tmp_path, env, key_file, capsys):
    live = tmp_path / "live.db"
    conn, _ = _populate(live, load_key(key_file), _canary())
    sealed = create_backup(conn, tmp_path, load_key(key_file))
    conn.close()
    before = live.read_bytes()
    assert main(["admin", "--db", str(live), "restore", str(sealed)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert live.read_bytes() == before


def test_restore_refuses_the_wrong_key(tmp_path, env, capsys, monkeypatch):
    live = tmp_path / "live.db"
    conn, _ = _populate(live, os.urandom(32), _canary())
    sealed = create_backup(conn, tmp_path, os.urandom(32))
    conn.close()
    target = tmp_path / "out.db"
    assert main(["admin", "--db", str(target), "restore", str(sealed)]) == 1
    assert "does not open with this vault key" in capsys.readouterr().err
    assert not target.exists()


def test_restore_refuses_a_tampered_backup(tmp_path):
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    sealed = create_backup(conn, tmp_path, key)
    conn.close()
    raw = bytearray(sealed.read_bytes())
    raw[-5] ^= 0x01
    sealed.write_bytes(bytes(raw))
    with pytest.raises(BackupError, match="damaged"):
        restore_backup(sealed, tmp_path / "out.db", key)
    assert not (tmp_path / "out.db").exists()


def test_restore_refuses_a_file_that_is_not_a_backup(tmp_path):
    plain = tmp_path / "plain.db"
    open_store(plain).close()
    with pytest.raises(BackupError, match="not a Bosworth backup"):
        restore_backup(plain, tmp_path / "out.db", os.urandom(32))


def test_restore_refuses_a_newer_schema(tmp_path):
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    conn.execute("PRAGMA user_version = 999")
    sealed = create_backup(conn, tmp_path, key)
    conn.close()
    with pytest.raises(BackupError, match="newer than this Bosworth"):
        restore_backup(sealed, tmp_path / "out.db", key)
    assert not (tmp_path / "out.db").exists()


def test_backup_key_is_not_the_vault_key():
    key = os.urandom(32)
    assert backup_key(key) != key and len(backup_key(key)) == 32
    assert backup_key(key) == backup_key(key)


def test_prune_keeps_the_newest(tmp_path):
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    start = datetime(2026, 12, 1, 3, 0, tzinfo=UTC)
    made = [create_backup(conn, tmp_path, key, now=start + timedelta(days=d)) for d in range(16)]
    conn.close()
    other = tmp_path / "notes.txt"
    other.write_text("not a backup")
    removed = prune(tmp_path, keep=14)
    assert removed == made[:2]
    left = sorted(p for p in tmp_path.iterdir() if p.name.endswith(".db.enc"))
    assert left == made[2:]
    assert other.exists()


def test_backup_never_overwrites(tmp_path):
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    now = datetime(2026, 12, 13, 3, 0, tzinfo=UTC)
    create_backup(conn, tmp_path, key, now=now)
    with pytest.raises(BackupError, match="already exists"):
        create_backup(conn, tmp_path, key, now=now)
    conn.close()


def test_backup_cli_defaults_and_keep(tmp_path, env, capsys, monkeypatch):
    live = tmp_path / "live.db"
    open_store(live).close()
    assert main(["admin", "--db", str(live), "backup"]) == 1  # default dir is missing
    assert "backup directory does not exist" in capsys.readouterr().err
    (tmp_path / "backups").mkdir()
    assert main(["admin", "--db", str(live), "backup"]) == 0
    assert len(list((tmp_path / "backups").iterdir())) == 1
    assert main(["admin", "--db", str(live), "backup", "--keep", "0"]) == 1
    conn = sqlite3.connect(live)
    rows = conn.execute(
        "SELECT decision, reason FROM audit_events WHERE operation = 'admin:backup'"
    ).fetchall()
    conn.close()
    assert ("allow", "operator") in rows and ("deny", "invalid_argument") in rows


def test_backup_cli_needs_the_vault_key(tmp_path, monkeypatch, capsys):
    for name in ("BOSWORTH_VAULT_KEY_FILE", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    live = tmp_path / "live.db"
    open_store(live).close()
    (tmp_path / "backups").mkdir()
    assert main(["admin", "--db", str(live), "backup"]) == 1
    assert "no vault key" in capsys.readouterr().err
    assert list((tmp_path / "backups").iterdir()) == []


def _pretend_absent(monkeypatch, target: Path) -> None:
    """Make the up-front existence check miss ``target``, as a racing writer would."""
    real = Path.exists

    def exists(self, *args, **kwargs):
        return False if self == target else real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "exists", exists)


def test_backup_publish_refuses_a_target_that_appeared_meanwhile(tmp_path, monkeypatch):
    # Copilot on PR 18: the timer and a manual backup in the same second could replace
    # each other's file. Publishing must refuse a name that exists by then.
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    now = datetime(2026, 12, 13, 3, 0, tzinfo=UTC)
    first = create_backup(conn, tmp_path, key, now=now)
    before = first.read_bytes()
    _pretend_absent(monkeypatch, first)
    with pytest.raises(BackupError, match="already exists"):
        create_backup(conn, tmp_path, key, now=now)
    conn.close()
    assert first.read_bytes() == before
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".partial")]


def test_restore_never_touches_a_target_that_appeared_meanwhile(tmp_path, monkeypatch):
    # Copilot on PR 18: restore checked the target, then opened it later, so a file
    # created in between was overwritten, or deleted on failure.
    key = os.urandom(32)
    conn = open_store(tmp_path / "live.db")
    backup = create_backup(conn, tmp_path, key)
    conn.close()
    target = tmp_path / "restored.db"
    target.write_bytes(b"someone else's file")
    _pretend_absent(monkeypatch, target)
    with pytest.raises(BackupError, match="already exists"):
        restore_backup(backup, target, key)
    assert target.read_bytes() == b"someone else's file"
