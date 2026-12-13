"""ASGI gate in front of the MCP endpoint (design §5.2, §5.3; AT-B1 to AT-B3, AT-F6).

Every request whose path is ``/mcp`` or below passes through, in order:

1. A token in the query string is refused (401), even alongside a valid header.
2. Exactly one ``Authorization: Bearer <token>`` header, else 401.
3. ``JwtVerifier.verify``; any failure is 401 with the standard challenge only.
4. ``bosworth:read`` must be granted, else 403 ``insufficient_scope``.
5. The per-principal ``(iss, sub)`` rate limit, else 429 with ``Retry-After``.

Then the request goes on with ``scope["user"]`` and ``scope["auth"]`` set the way the MCP
SDK expects, so ``get_access_token()`` works inside tools. Other paths (``/healthz``,
the metadata documents) pass through untouched.
"""

from __future__ import annotations

import json
import logging
from urllib.parse import parse_qsl

from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from starlette.authentication import AuthCredentials
from starlette.types import ASGIApp, Receive, Scope, Send

from bosworth.auth import REQUIRED_SCOPE
from bosworth.auth.ratelimit import PrincipalRateLimiter
from bosworth.auth.verifier import InvalidToken, JwtVerifier

logger = logging.getLogger(__name__)

QUERY_TOKEN_PARAMS = frozenset({"access_token"})


class BearerGate:
    def __init__(
        self,
        app: ASGIApp,
        *,
        verifier: JwtVerifier,
        limiter: PrincipalRateLimiter,
        resource_metadata_url: str,
        protected_path: str = "/mcp",
    ) -> None:
        self._inner = AuthContextMiddleware(app)
        self._passthrough = app
        self._verifier = verifier
        self._limiter = limiter
        self._metadata_url = resource_metadata_url
        self._path = protected_path

    def _protects(self, path: str) -> bool:
        return path == self._path or path.startswith(self._path + "/")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._protects(scope.get("path", "")):
            await self._passthrough(scope, receive, send)
            return

        query = scope.get("query_string", b"").decode("latin-1")
        if any(name in QUERY_TOKEN_PARAMS for name, _ in parse_qsl(query, keep_blank_values=True)):
            await self._unauthorized(send, error="invalid_request")
            return

        values = [v for k, v in scope.get("headers", []) if k.lower() == b"authorization"]
        if not values:
            await self._unauthorized(send, error=None)
            return
        if len(values) > 1:
            await self._unauthorized(send, error="invalid_request")
            return
        # RFC 6750: credentials = "Bearer" 1*SP b64token
        scheme, _, token = values[0].decode("latin-1").partition(" ")
        token = token.lstrip(" ")
        if scheme.lower() != "bearer" or not token:
            await self._unauthorized(send, error="invalid_token")
            return

        try:
            access = await self._verifier.verify(token)
        except InvalidToken as exc:
            logger.info("access token refused: %s", exc)  # never logs the token
            await self._unauthorized(send, error="invalid_token")
            return
        except Exception:  # fail closed: an unexpected error is a refusal, not a 500
            logger.exception("access token check failed unexpectedly")
            await self._unauthorized(send, error="invalid_token")
            return

        if REQUIRED_SCOPE not in access.scopes:
            await self._forbidden(send)
            return

        principal = (str((access.claims or {})["iss"]), str(access.subject))
        retry_after = self._limiter.check(principal)
        if retry_after is not None:
            await self._too_many(send, retry_after)
            return

        scope = dict(scope)
        scope["user"] = AuthenticatedUser(access)
        scope["auth"] = AuthCredentials(access.scopes)
        await self._inner(scope, receive, send)

    def _challenge(self, error: str | None) -> str:
        params = []
        if error:
            params.append(f'error="{error}"')
        params.append(f'resource_metadata="{self._metadata_url}"')
        params.append(f'scope="{REQUIRED_SCOPE}"')
        return "Bearer " + ", ".join(params)

    async def _unauthorized(self, send: Send, *, error: str | None) -> None:
        await _respond(
            send,
            401,
            {"error": error or "unauthorized"},
            [("www-authenticate", self._challenge(error))],
        )

    async def _forbidden(self, send: Send) -> None:
        await _respond(
            send,
            403,
            {"error": "insufficient_scope"},
            [("www-authenticate", self._challenge("insufficient_scope"))],
        )

    async def _too_many(self, send: Send, retry_after: int) -> None:
        await _respond(send, 429, {"error": "rate_limited"}, [("retry-after", str(retry_after))])


async def _respond(
    send: Send, status: int, body: dict[str, str], headers: list[tuple[str, str]]
) -> None:
    payload = json.dumps(body).encode()
    raw_headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode()),
        (b"cache-control", b"no-store"),
    ] + [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers]
    await send({"type": "http.response.start", "status": status, "headers": raw_headers})
    await send({"type": "http.response.body", "body": payload})
