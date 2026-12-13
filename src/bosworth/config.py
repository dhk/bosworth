"""Configuration loading with fail-closed production checks (design §5.3, §13; AT-B5).

Configuration comes only from environment variables. ``load_settings`` collects every
problem it finds and raises one ``ConfigError`` listing them, so an operator can fix a
bad deployment in one pass. Nothing here reads secrets; issuer and resource URLs are
public values.

Rules:

* ``BOSWORTH_ENV`` defaults to ``production``. Forgetting to set it must never relax
  a check.
* In production, the process refuses to start if the test-verifier flag is set, the
  verifier is not a registered production verifier, the issuer or resource URL is
  missing, or either URL is not ``https://``.
* With the ``authkit_jwks`` verifier, ``BOSWORTH_JWKS_URL`` is required (https in
  production). Bosworth does not guess the issuer's JWKS location.
* ``BOSWORTH_RATE_LIMIT_PER_MINUTE`` caps requests per principal (default 60).
* ``BOSWORTH_DB_PATH`` is the SQLite file. Required in production; without it (in
  development and test) the server registers no tools.
* ``BOSWORTH_VAULT_KEY_FILE`` is the credential vault key (design §6.1). It defaults to
  ``$CREDENTIALS_DIRECTORY/bosworth-vault-key``, where systemd puts an encrypted
  credential (decision D6). Required whenever ``BOSWORTH_DB_PATH`` is set. Only the
  path is read here; the key file itself is read when the app is built.
* The resource URL is the canonical public MCP endpoint: ``<scheme>://<host>/mcp``, or
  ``<scheme>://<host>/<mount>/mcp`` when a reverse proxy publishes Bosworth under one
  path segment and strips it before forwarding (Tailscale Funnel ``--set-path`` does,
  design §4 Deployment). No trailing slash, query, fragment or user info. The same
  string becomes the protected-resource ``resource`` and the expected ``aud``
  (design §5.1). The process itself always serves ``/mcp``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit


class Environment(StrEnum):
    PRODUCTION = "production"
    DEVELOPMENT = "development"
    TEST = "test"


# Verifiers the code knows how to build. Only these names may be configured.
PRODUCTION_VERIFIERS: frozenset[str] = frozenset({"authkit_jwks"})
TEST_VERIFIERS: frozenset[str] = frozenset({"local_test"})
REGISTERED_VERIFIERS: frozenset[str] = PRODUCTION_VERIFIERS | TEST_VERIFIERS

DEFAULT_VERIFIER = "authkit_jwks"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DEFAULT_RATE_LIMIT_PER_MINUTE = 60
VAULT_CREDENTIAL_NAME = "bosworth-vault-key"
MAX_RATE_LIMIT_PER_MINUTE = 100_000
MCP_PATH = "/mcp"
# One optional path segment a proxy strips before forwarding, e.g. "/bosworth".
MOUNT_PATTERN = re.compile(r"/[a-z0-9][a-z0-9-]{0,62}")

_FALSE_VALUES = frozenset({"", "0", "false", "no", "off"})


class ConfigError(Exception):
    """Raised when configuration is unusable. ``problems`` lists every reason."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("invalid configuration: " + "; ".join(problems))


@dataclass(frozen=True, slots=True)
class Settings:
    environment: Environment
    issuer: str
    resource_url: str
    verifier: str
    host: str
    port: int
    jwks_url: str | None = None
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    db_path: str | None = None
    vault_key_file: str | None = None

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION

    @property
    def mount_path(self) -> str:
        """The path a proxy strips before forwarding: ``""`` or e.g. ``"/bosworth"``."""
        return mount_path(self.resource_url)


def mount_path(resource_url: str) -> str:
    """The part of the resource URL's path before ``/mcp`` (already validated)."""
    return urlsplit(resource_url).path.removesuffix(MCP_PATH)


def _flag_is_set(value: str | None) -> bool:
    """Any value other than an explicit false counts as set (fail closed)."""
    if value is None:
        return False
    return value.strip().lower() not in _FALSE_VALUES


def _check_url(name: str, value: str, *, require_https: bool, path: str | None) -> list[str]:
    """Return every problem with ``value``; never raises.

    Checks the raw string as well as the parsed parts, because ``urlsplit`` silently
    drops some characters (tabs, newlines) and treats empty delimiters (``?``, ``#``,
    ``@``) as absent.
    """
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return [f"{name} must not contain whitespace or control characters"]
    try:
        parts = urlsplit(value)
    except ValueError:
        return [f"{name} is not a valid URL"]
    if parts.scheme not in ("https", "http"):
        return [f"{name} must be an absolute http(s) URL"]

    problems: list[str] = []
    if require_https and parts.scheme != "https":
        problems.append(f"{name} must use https in production")
    if not parts.hostname:
        problems.append(f"{name} must include a host")
    if "@" in parts.netloc:
        problems.append(f"{name} must not include user info")
    try:
        port = parts.port
    except ValueError:
        problems.append(f"{name} has an invalid port")
    else:
        if port == 0 or parts.netloc.endswith(":"):
            problems.append(f"{name} has an invalid port")
    if "?" in value or "#" in value:
        problems.append(f"{name} must not include a query or fragment")
    if path is not None and parts.path != path:
        problems.append(f"{name} path must be exactly {path} (no trailing slash)")
    return problems


def _check_resource_path(value: str) -> list[str]:
    path = urlsplit(value).path
    mount = path.removesuffix(MCP_PATH)
    if path.endswith(MCP_PATH) and (mount == "" or MOUNT_PATTERN.fullmatch(mount)):
        return []
    return [
        "BOSWORTH_RESOURCE_URL path must be /mcp or /<mount>/mcp, with one lower-case"
        " mount segment and no trailing slash"
    ]


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Build ``Settings`` from ``env`` (defaults to ``os.environ``) or raise ``ConfigError``."""
    source = os.environ if env is None else env
    problems: list[str] = []

    raw_env = source.get("BOSWORTH_ENV", Environment.PRODUCTION.value).strip().lower()
    try:
        environment = Environment(raw_env)
    except ValueError:
        problems.append("BOSWORTH_ENV must be one of: " + ", ".join(e.value for e in Environment))
        environment = Environment.PRODUCTION  # judge the rest by the strictest rules
    production = environment is Environment.PRODUCTION

    verifier = source.get("BOSWORTH_VERIFIER", DEFAULT_VERIFIER).strip()
    if verifier not in REGISTERED_VERIFIERS:
        problems.append("BOSWORTH_VERIFIER is not a registered verifier")
    elif production and verifier not in PRODUCTION_VERIFIERS:
        problems.append("BOSWORTH_VERIFIER is a test verifier, refused in production")

    if production and _flag_is_set(source.get("BOSWORTH_TEST_VERIFIER")):
        problems.append("BOSWORTH_TEST_VERIFIER is set, refused in production")

    issuer = source.get("BOSWORTH_ISSUER", "").strip()
    if not issuer:
        problems.append("BOSWORTH_ISSUER is required")
    else:
        problems += _check_url("BOSWORTH_ISSUER", issuer, require_https=production, path=None)

    resource_url = source.get("BOSWORTH_RESOURCE_URL", "").strip()
    if not resource_url:
        problems.append("BOSWORTH_RESOURCE_URL is required")
    else:
        url_problems = _check_url(
            "BOSWORTH_RESOURCE_URL", resource_url, require_https=production, path=None
        )
        problems += url_problems or _check_resource_path(resource_url)

    jwks_url = source.get("BOSWORTH_JWKS_URL", "").strip() or None
    if verifier == "authkit_jwks" and jwks_url is None:
        problems.append("BOSWORTH_JWKS_URL is required for the authkit_jwks verifier")
    if jwks_url is not None:
        problems += _check_url("BOSWORTH_JWKS_URL", jwks_url, require_https=production, path=None)

    rate_limit = DEFAULT_RATE_LIMIT_PER_MINUTE
    raw_rate = source.get("BOSWORTH_RATE_LIMIT_PER_MINUTE")
    if raw_rate is not None:
        try:
            rate_limit = int(raw_rate)
        except ValueError:
            problems.append("BOSWORTH_RATE_LIMIT_PER_MINUTE must be an integer")
        else:
            if not 1 <= rate_limit <= MAX_RATE_LIMIT_PER_MINUTE:
                problems.append(
                    "BOSWORTH_RATE_LIMIT_PER_MINUTE must be between 1 and "
                    f"{MAX_RATE_LIMIT_PER_MINUTE}"
                )

    db_path = source.get("BOSWORTH_DB_PATH", "").strip() or None
    if production and db_path is None:
        problems.append("BOSWORTH_DB_PATH is required in production")
    if db_path is not None and not db_path.startswith("/"):
        # ``:memory:`` is refused too: each tool call opens its own connection, so an
        # in-memory database would be empty on every call.
        problems.append("BOSWORTH_DB_PATH must be an absolute path to a database file")

    vault_key_file = source.get("BOSWORTH_VAULT_KEY_FILE", "").strip() or None
    credentials_dir = source.get("CREDENTIALS_DIRECTORY", "").strip()
    if vault_key_file is None and credentials_dir:
        vault_key_file = f"{credentials_dir.rstrip('/')}/{VAULT_CREDENTIAL_NAME}"
    if db_path is not None and vault_key_file is None:
        problems.append(
            "BOSWORTH_VAULT_KEY_FILE is required (or CREDENTIALS_DIRECTORY holding "
            f"{VAULT_CREDENTIAL_NAME}) when BOSWORTH_DB_PATH is set"
        )
    if vault_key_file is not None and not vault_key_file.startswith("/"):
        problems.append("BOSWORTH_VAULT_KEY_FILE must be an absolute path")

    host = source.get("BOSWORTH_HOST", DEFAULT_HOST).strip() or DEFAULT_HOST
    port = DEFAULT_PORT
    raw_port = source.get("BOSWORTH_PORT")
    if raw_port is not None:
        try:
            port = int(raw_port)
        except ValueError:
            problems.append("BOSWORTH_PORT must be an integer")
        else:
            if not 1 <= port <= 65535:
                problems.append("BOSWORTH_PORT must be between 1 and 65535")

    if problems:
        raise ConfigError(problems)

    return Settings(
        environment=environment,
        issuer=issuer,
        resource_url=resource_url,
        verifier=verifier,
        host=host,
        port=port,
        jwks_url=jwks_url,
        rate_limit_per_minute=rate_limit,
        db_path=db_path,
        vault_key_file=vault_key_file,
    )
