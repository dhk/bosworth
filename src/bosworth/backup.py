"""Encrypted database backups and restore (design §10 Backups, decision D5; AT-F4).

A backup is a consistent snapshot taken with SQLite's online backup API, serialized in
memory and written as one AES-256-GCM sealed file. The plain database never touches
the backup directory. The backup key is derived from the vault key with HKDF under its
own label, so there is one secret to keep (systemd encrypted credential, D6) and the
vault key itself is never used for a second purpose. Restoring needs the vault key
anyway, because the source credentials inside are sealed with it.

File format: ``MAGIC`` + 12-byte nonce + ciphertext, with ``MAGIC`` as associated data.
Names are ``bosworth-YYYYMMDDTHHMMSSZ.db.enc``; ``prune`` keeps the newest ``keep``.

Restore writes into a fresh path only (never over a live database), checks integrity
and schema, and leaves swapping files to the operator (runbook), with the service
stopped.
"""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from bosworth.store.db import connect, latest_version, schema_version

MAGIC = b"BOSWORTH-BACKUP-1\n"
NONCE_BYTES = 12
DEFAULT_KEEP = 14  # decision D5: 14 daily copies
NAME_PATTERN = re.compile(r"bosworth-\d{8}T\d{6}Z\.db\.enc")
_HKDF_INFO = b"bosworth backup key v1"


class BackupError(Exception):
    """A backup or restore that did not happen. The message holds no secret."""


def backup_key(vault_key: bytes) -> bytes:
    """The backup key: HKDF-SHA256 of the vault key under a backup-only label."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(vault_key)


def _as_rollback_journal(image: bytes) -> bytes:
    """Mark a database image as rollback-journal, not WAL (header bytes 18 and 19).

    The live database runs in WAL mode and the backup copies its header as it is, but
    an in-memory database cannot open a WAL image. Setting both bytes to 1 is the
    documented way to make it readable; ``connect`` turns WAL back on at restore.
    """
    if len(image) < 100 or image[18:20] not in (b"\x01\x01", b"\x02\x02"):
        return image
    return image[:18] + b"\x01\x01" + image[20:]


def _snapshot(conn: sqlite3.Connection) -> bytes:
    memory = sqlite3.connect(":memory:")
    try:
        conn.backup(memory)
        return _as_rollback_journal(memory.serialize())
    finally:
        memory.close()


def _write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to a new file, mode 0600, synced. Never overwrites."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_backup(
    conn: sqlite3.Connection, dest_dir: Path, vault_key: bytes, *, now: datetime | None = None
) -> Path:
    """Seal a snapshot of ``conn``'s database into ``dest_dir``; return the new file."""
    if not dest_dir.is_dir():
        raise BackupError(f"backup directory does not exist: {dest_dir}")
    stamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = dest_dir / f"bosworth-{stamp}.db.enc"
    if target.exists():
        raise BackupError(f"a backup named {target.name} already exists")
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(backup_key(vault_key)).encrypt(nonce, _snapshot(conn), MAGIC)
    # Each run stages under its own name and publishes with link(), which refuses an
    # existing name, so two backups in the same second (the timer and a manual run)
    # never replace or publish each other's file.
    partial = dest_dir / f".{target.name}.{secrets.token_hex(8)}.partial"
    try:
        _write_private(partial, MAGIC + nonce + sealed)
        try:
            os.link(partial, target)
        except FileExistsError:
            raise BackupError(f"a backup named {target.name} already exists") from None
    finally:
        partial.unlink(missing_ok=True)
    _sync_dir(dest_dir)
    return target


def prune(dest_dir: Path, keep: int = DEFAULT_KEEP) -> list[Path]:
    """Delete all but the newest ``keep`` backups (by name, which sorts by time)."""
    if keep < 1:
        raise BackupError("keep must be at least 1")
    backups = sorted(p for p in dest_dir.iterdir() if NAME_PATTERN.fullmatch(p.name))
    removed = backups[:-keep]
    for path in removed:
        path.unlink()
    return removed


def _open_sealed(source: Path, vault_key: bytes) -> bytes:
    try:
        raw = source.read_bytes()
    except OSError:
        raise BackupError(f"backup cannot be read: {source}") from None
    if not raw.startswith(MAGIC) or len(raw) < len(MAGIC) + NONCE_BYTES + 16:
        raise BackupError("not a Bosworth backup")
    nonce = raw[len(MAGIC) : len(MAGIC) + NONCE_BYTES]
    try:
        return AESGCM(backup_key(vault_key)).decrypt(nonce, raw[len(MAGIC) + NONCE_BYTES :], MAGIC)
    except InvalidTag:
        raise BackupError("backup does not open with this vault key, or is damaged") from None


def restore_backup(source: Path, target: Path, vault_key: bytes) -> int:
    """Restore ``source`` into the new file ``target``; return its schema version.

    Refuses an existing target, a backup that does not decrypt, a database that fails
    ``integrity_check``, and a schema newer than this Bosworth. An older schema is
    left as it is; ``bosworth admin restore`` migrates it, as a start would.
    """
    if not target.parent.is_dir():
        raise BackupError(f"restore directory does not exist: {target.parent}")
    # Reserve the target first (O_EXCL, 0600): a file someone else creates at that path
    # is never opened, overwritten or cleaned up by this restore.
    try:
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise BackupError(f"restore target already exists: {target}") from None
    os.close(fd)

    memory = sqlite3.connect(":memory:")
    try:
        image = _open_sealed(source, vault_key)
        try:
            memory.deserialize(_as_rollback_journal(image))
            check = memory.execute("PRAGMA integrity_check").fetchall()
        except sqlite3.DatabaseError:
            raise BackupError("backup holds a damaged database") from None
        if check != [("ok",)]:
            raise BackupError("backup holds a damaged database")
        version = schema_version(memory)
        if version > latest_version():
            raise BackupError(
                f"backup schema version {version} is newer than this Bosworth ({latest_version()})"
            )
        # The reserved file is empty; connect() opens it as a new database, in WAL.
        out = connect(target)
        try:
            memory.backup(out)
        finally:
            out.close()
    except BaseException:
        for suffix in ("", "-wal", "-shm"):
            Path(f"{target}{suffix}").unlink(missing_ok=True)
        raise
    finally:
        memory.close()
    return version
