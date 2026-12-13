"""HTTP application: ``/healthz``, protected-resource metadata, and the MCP endpoint.

``/mcp`` is the MCP SDK's stateless streamable-HTTP app behind ``BearerGate``. The SDK's
own auth is not used: its 401 omits the ``scope`` parameter and it normalizes the
resource comparison, where the design wants an exact match (§5.2, §5.3). The gate does
both checks itself and then hands the SDK an ``AccessToken`` the usual way.

With ``BOSWORTH_DB_PATH`` set, the app migrates the database, reads the vault key,
loads and checks every actor manifest, pack and adapter (refusing to start if any is
invalid, design §12), turns on log scrubbing and registers the read-only tools
``list_capabilities`` and ``get_connection_status``. Without a database (development
and tests of sign-in alone) no tools are registered.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from bosworth import __version__
from bosworth.actors.manifest import ManifestError
from bosworth.actors.registry import Registry, load_registry
from bosworth.auth.gate import BearerGate
from bosworth.auth.keys import JwksKeySource, KeySource, http_fetcher
from bosworth.auth.metadata import metadata_document, metadata_paths, metadata_url
from bosworth.auth.ratelimit import PrincipalRateLimiter
from bosworth.auth.verifier import JwtVerifier
from bosworth.capabilities import Services
from bosworth.config import MCP_PATH, ConfigError, Settings
from bosworth.store.db import StoreError, open_store
from bosworth.tools import register_tools
from bosworth.vault import Vault, VaultError, install_log_scrubber, load_key

NO_STORE = {"Cache-Control": "no-store"}


async def healthz(_request: Request) -> JSONResponse:
    # Liveness only. Discloses no configuration, tenant, source or account detail.
    return JSONResponse({"status": "ok", "version": __version__}, headers=NO_STORE)


def _key_source(
    settings: Settings, injected: KeySource | None, clock: Callable[[], float]
) -> KeySource:
    if injected is not None:
        # Injected keys are how the local test issuer works. Never with a real verifier.
        if settings.verifier != "local_test" or settings.is_production:
            raise ConfigError(["injected verification keys are allowed only with local_test"])
        return injected
    if settings.verifier == "authkit_jwks" and settings.jwks_url:
        return JwksKeySource(http_fetcher(settings.jwks_url), clock=clock)
    raise ConfigError([f"verifier {settings.verifier!r} has no key source"])


def _services(
    settings: Settings,
    registry: Registry | None,
    transport: httpx.BaseTransport | None,
) -> Services | None:
    if settings.db_path is None:
        return None
    problems: list[str] = []
    try:
        open_store(settings.db_path).close()
    except (StoreError, sqlite3.Error, OSError) as exc:
        problems.append(f"database cannot be opened: {exc.__class__.__name__}")
    vault: Vault | None = None
    try:
        vault = Vault(load_key(settings.vault_key_file or ""))
    except VaultError as exc:
        problems.append(str(exc))
    try:
        registry = registry if registry is not None else load_registry()
    except ManifestError as exc:
        problems += [f"manifest: {p}" for p in exc.problems]
    if problems or vault is None or registry is None:
        raise ConfigError(problems)
    return Services(
        db_path=settings.db_path,
        registry=registry,
        vault=vault,
        trusted_issuer=settings.issuer,
        transport=transport,
    )


def create_app(
    settings: Settings,
    *,
    key_source: KeySource | None = None,
    clock: Callable[[], float] = time.time,
    registry: Registry | None = None,
    egress_transport: httpx.BaseTransport | None = None,
) -> Starlette:
    """Build the app from already-validated settings.

    Taking ``Settings`` (not raw environment) means an app cannot exist without a
    configuration that passed ``load_settings``. ``key_source``, ``clock``,
    ``registry`` and ``egress_transport`` exist for tests; ``key_source`` is refused
    unless the verifier is ``local_test``.
    """
    keys = _key_source(settings, key_source, clock)
    if (registry is not None or egress_transport is not None) and settings.is_production:
        raise ConfigError(["injected registry or transport is refused in production"])
    services = _services(settings, registry, egress_transport)
    if services is not None:
        install_log_scrubber()
    resource = settings.resource_url
    netloc = urlsplit(resource).netloc
    origin = f"{urlsplit(resource).scheme}://{netloc}"

    server = MCPServer(name="bosworth", version=__version__)
    server.custom_route("/healthz", methods=["GET"])(healthz)

    document = metadata_document(resource, settings.issuer)

    async def protected_resource(_request: Request) -> JSONResponse:
        return JSONResponse(document, headers=NO_STORE)

    for path in metadata_paths(resource):
        server.custom_route(path, methods=["GET"])(protected_resource)

    if services is not None:
        register_tools(server, services)

    app = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[netloc],
            allowed_origins=[origin],
        ),
    )
    app.add_middleware(
        BearerGate,
        verifier=JwtVerifier(issuer=settings.issuer, resource_url=resource, keys=keys, clock=clock),
        limiter=PrincipalRateLimiter(settings.rate_limit_per_minute, clock=clock),
        resource_metadata_url=metadata_url(resource),
        protected_path=MCP_PATH,
    )
    app.state.settings = settings
    app.state.services = services
    return app
