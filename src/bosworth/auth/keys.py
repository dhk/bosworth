"""Verification keys (design §5.3, JWKS handling).

Keys are cached by ``kid``. An unknown ``kid`` triggers at most one refetch per
``min_refetch_interval`` seconds; if the fetch fails or the key is still unknown, the
caller gets ``None`` and denies. A successful fetch replaces the whole key set, so a key
the issuer has retired stops verifying once a refetch happens.

Only RSA signing keys usable with RS256 are kept. Anything else in the JWKS is ignored.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

import httpx
from jwt import PyJWK
from jwt.exceptions import PyJWKError

logger = logging.getLogger(__name__)

MIN_REFETCH_INTERVAL = 60.0
CACHE_TTL = 15 * 60.0
FETCH_TIMEOUT = 5.0
MAX_JWKS_BYTES = 256 * 1024

JwksFetcher = Callable[[], Awaitable[Mapping[str, Any]]]


class KeySource(Protocol):
    async def get_key(self, kid: str) -> Any | None:
        """Return the public key for ``kid``, or ``None`` to deny."""
        ...


def parse_jwks(document: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``{kid: public key}`` for the RS256 signing keys in a JWKS document."""
    keys: dict[str, Any] = {}
    entries = document.get("keys")
    if not isinstance(entries, list):
        raise ValueError("JWKS has no keys list")
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        if entry.get("kty") != "RSA":
            continue
        if entry.get("use", "sig") != "sig":
            continue
        if entry.get("alg", "RS256") != "RS256":
            continue
        if any(field in entry for field in ("d", "p", "q", "dp", "dq", "qi")):
            continue  # never accept a private key, even one published by mistake
        try:
            keys[kid] = PyJWK(entry, algorithm="RS256").key
        except PyJWKError:
            continue
    return keys


def http_fetcher(
    url: str,
    *,
    timeout: float = FETCH_TIMEOUT,
    transport: httpx.AsyncBaseTransport | None = None,
) -> JwksFetcher:
    """Fetch a JWKS with a short timeout and no redirects, reading at most
    ``MAX_JWKS_BYTES`` before giving up. ``transport`` exists for tests."""

    async def fetch() -> Mapping[str, Any]:
        async with (
            httpx.AsyncClient(
                timeout=timeout, follow_redirects=False, transport=transport
            ) as client,
            client.stream("GET", url, headers={"Accept": "application/json"}) as response,
        ):
            response.raise_for_status()
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_JWKS_BYTES:  # stop reading at the cap
                    raise ValueError("JWKS response too large")
        document = json.loads(body)
        if not isinstance(document, dict):
            raise ValueError("JWKS is not a JSON object")
        return document

    return fetch


class JwksKeySource:
    """Cached JWKS keys with a bounded refetch rate."""

    def __init__(
        self,
        fetch: JwksFetcher,
        *,
        clock: Callable[[], float] = time.time,
        min_refetch_interval: float = MIN_REFETCH_INTERVAL,
        cache_ttl: float = CACHE_TTL,
    ) -> None:
        self._fetch = fetch
        self._clock = clock
        self._min_refetch_interval = min_refetch_interval
        self._cache_ttl = cache_ttl
        self._keys: dict[str, Any] = {}
        self._last_attempt: float | None = None
        self._last_success: float | None = None
        self._lock = asyncio.Lock()

    def _may_refetch(self, now: float) -> bool:
        return self._last_attempt is None or now - self._last_attempt >= self._min_refetch_interval

    def _is_stale(self, now: float) -> bool:
        return self._last_success is None or now - self._last_success >= self._cache_ttl

    async def get_key(self, kid: str) -> Any | None:
        now = self._clock()
        if kid in self._keys and not self._is_stale(now):
            return self._keys[kid]
        async with self._lock:
            now = self._clock()
            if (kid not in self._keys or self._is_stale(now)) and self._may_refetch(now):
                await self._refetch(now)
            return self._keys.get(kid)

    async def _refetch(self, now: float) -> None:
        self._last_attempt = now
        try:
            keys = parse_jwks(await self._fetch())
        except Exception:  # any failure keeps the previous set and denies unknown kids
            logger.warning("JWKS fetch failed; keeping %d cached key(s)", len(self._keys))
            return
        self._keys = keys
        self._last_success = now
