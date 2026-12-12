"""Opening the database and applying migrations.

``connect`` turns on foreign keys, WAL and a busy timeout on every connection, and
creates a new database file readable by its owner only. ``migrate`` applies pending
migrations in one transaction each and refuses a database that a newer Bosworth has
migrated, rather than running against a schema it does not know.
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from bosworth.store.migrations import MIGRATIONS

BUSY_TIMEOUT_MS = 5000


class StoreError(Exception):
    """The database cannot be used safely as it stands."""


def utc_now() -> str:
    """Current time as an RFC 3339 UTC string with seconds precision."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path: str | os.PathLike[str]) -> sqlite3.Connection:
    """Open (creating if needed) the database at ``path``.

    ``:memory:`` is accepted for tests. A new file is created with mode 0600 before
    SQLite opens it, so there is no window in which other users can read it.
    """
    target = str(path)
    if target != ":memory:":
        file = Path(target)
        if not file.parent.is_dir():
            raise StoreError(f"database directory does not exist: {file.parent}")
        if not file.exists():
            fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
    conn = sqlite3.connect(target, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    if target != ":memory:":
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            conn.close()
            raise StoreError(f"could not enable WAL journal mode (got {mode!r})")
    if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        conn.close()
        raise StoreError("could not enable foreign keys")
    return conn


def schema_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def latest_version() -> int:
    return MIGRATIONS[-1][0]


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Apply pending migrations; return the versions applied (empty if up to date)."""
    current = schema_version(conn)
    latest = latest_version()
    if current > latest:
        raise StoreError(
            f"database schema version {current} is newer than this Bosworth ({latest})"
        )
    applied: list[int] = []
    for version, sql in MIGRATIONS:
        if version <= current:
            continue
        # executescript commits any open transaction first, so wrap explicitly, and roll
        # back on failure so a half-applied migration never sticks.
        try:
            conn.executescript(
                f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {version};\nCOMMIT;"
            )
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        applied.append(version)
    return applied


def open_store(path: str | os.PathLike[str]) -> sqlite3.Connection:
    """Connect and migrate. The usual way to get a ready database."""
    conn = connect(path)
    try:
        migrate(conn)
    except Exception:
        conn.close()
        raise
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a block atomically. Nests safely (savepoints), rolls back on any error."""
    name = f"sp_{uuid.uuid4().hex}"
    conn.execute(f"SAVEPOINT {name}")
    try:
        yield conn
    except BaseException:
        conn.execute(f"ROLLBACK TO {name}")
        conn.execute(f"RELEASE {name}")
        raise
    conn.execute(f"RELEASE {name}")
