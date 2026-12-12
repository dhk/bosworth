"""HTTP application: ``/healthz``, protected-resource metadata, and the MCP endpoint.

``/mcp`` is the MCP SDK's stateless streamable-HTTP app behind ``BearerGate``. The SDK's
own auth is not used: its 401 omits the ``scope`` parameter and it normalizes the
resource comparison, where the design wants an exact match (§5.2, §5.3). The gate does
both checks itself and then hands the SDK an ``AccessToken`` the usual way.

No tools are registered yet; they arrive with the capability tools (PR 4).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from urllib.parse import urlsplit

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from bosworth import __version__
from bosworth.auth.gate import BearerGate
from bosworth.auth.keys import JwksKeySource, KeySource, http_fetcher
from bosworth.auth.metadata import metadata_document, metadata_paths, metadata_url
from bosworth.auth.ratelimit import PrincipalRateLimiter
from bosworth.auth.verifier import JwtVerifier
from bosworth.config import MCP_PATH, ConfigError, Settings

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


def create_app(
    settings: Settings,
    *,
    key_source: KeySource | None = None,
    clock: Callable[[], float] = time.time,
) -> Starlette:
    """Build the app from already-validated settings.

    Taking ``Settings`` (not raw environment) means an app cannot exist without a
    configuration that passed ``load_settings``. ``key_source`` and ``clock`` exist for
    tests; ``key_source`` is refused unless the verifier is ``local_test``.
    """
    keys = _key_source(settings, key_source, clock)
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
    return app
