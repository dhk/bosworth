from __future__ import annotations

import pytest

GOOD_PRODUCTION_ENV = {
    "BOSWORTH_ENV": "production",
    "BOSWORTH_VERIFIER": "authkit_jwks",
    "BOSWORTH_ISSUER": "https://auth.example.test",
    "BOSWORTH_RESOURCE_URL": "https://bosworth.example.test/mcp",
    "BOSWORTH_JWKS_URL": "https://auth.example.test/oauth2/jwks",
    "BOSWORTH_DB_PATH": "/var/lib/bosworth/bosworth.db",
    "BOSWORTH_VAULT_KEY_FILE": "/run/credentials/bosworth.service/bosworth-vault-key",
}


@pytest.fixture
def good_env() -> dict[str, str]:
    return dict(GOOD_PRODUCTION_ENV)


@pytest.fixture
def conn(tmp_path):
    from bosworth.store.db import open_store

    connection = open_store(tmp_path / "bosworth.db")
    yield connection
    connection.close()


@pytest.fixture
def world(conn):
    from tests._store import build_world

    return build_world(conn)


def write_vault_key(path) -> str:
    """A fresh random 32-byte vault key, mode 0600, as systemd would provide it."""
    import os

    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(os.urandom(32))
    return str(path)


@pytest.fixture
def runtime_env(good_env, tmp_path) -> dict[str, str]:
    """Good production settings whose database and vault key really exist."""
    good_env["BOSWORTH_DB_PATH"] = str(tmp_path / "bosworth.db")
    good_env["BOSWORTH_VAULT_KEY_FILE"] = write_vault_key(tmp_path / "vault-key")
    return good_env
