"""The only HTTP client adapters may use to reach a source (design §6).

``EgressClient`` is bound to one actor's manifest hosts when an adapter is called, so
an adapter cannot reach a host its reviewed manifest does not list. It enforces:

* https only, the manifest's hosts only, default port only, no user info in the URL;
* GET and HEAD only (v0.1 is read only, decision D10), plus one POST to the token
  endpoint the manifest names, which swaps the stored credential for a short-lived
  token and changes nothing in the source (``exchange``);
* no redirects followed (a 3xx is returned to the adapter as a response);
* 10 s connect and read timeouts, a 2 MB response cap read as a stream;
* at most 2 retries, only on 429 and 5xx, with jittered backoff that honours
  ``Retry-After`` and never runs past the caller's deadline;
* a per-tenant, per-actor token bucket.

It never sees the inbound MCP token: tools do not pass it to adapters, and AT-D10 checks
the recorded requests.
"""

from __future__ import annotations

import math
import random
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_RETRIES = 2
MAX_BACKOFF_SECONDS = 8.0
READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
RETRY_STATUSES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

# Per tenant and actor. Below every provider's published limit (design §6).
BUCKET_RATE_PER_SECOND = 5.0
BUCKET_BURST = 10
# An empty bucket is waited for when its next token is this close; longer fails at once.
MAX_LIMITER_WAIT_SECONDS = 2.0


class EgressRefused(Exception):
    """A request Bosworth will not send. The message names the rule, never the URL."""


class EgressFailed(Exception):
    """The source could not be read: network error, timeout, size cap or rate limit."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class EgressResponse:
    status_code: int
    headers: Mapping[str, str]
    content: bytes


class TokenBucket:
    """Thread-safe buckets keyed by (tenant_id, actor_id)."""

    def __init__(
        self,
        rate: float = BUCKET_RATE_PER_SECOND,
        burst: int = BUCKET_BURST,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._rate = rate
        self._burst = float(burst)
        self._clock = clock
        self._lock = threading.Lock()
        self._state: dict[tuple[str, str], tuple[float, float]] = {}

    def take(self, key: tuple[str, str]) -> bool:
        now = self._clock()
        with self._lock:
            tokens, last = self._state.get(key, (self._burst, now))
            tokens = min(self._burst, tokens + (now - last) * self._rate)
            if tokens < 1:
                self._state[key] = (tokens, now)
                return False
            self._state[key] = (tokens - 1, now)
            return True

    def wait_for(self, key: tuple[str, str]) -> float:
        """Seconds until ``take`` would succeed for ``key``; infinite if it never will."""
        now = self._clock()
        with self._lock:
            tokens, last = self._state.get(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - last) * self._rate)
        if tokens >= 1:
            return 0.0
        if self._burst < 1 or self._rate <= 0:
            return math.inf
        return (1 - tokens) / self._rate


def _retry_after(value: str | None, now: float) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - now)


class EgressClient:
    """Read-only HTTP access for one actor in one tenant."""

    def __init__(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        hosts: frozenset[str],
        bucket: TokenBucket,
        token_url: re.Pattern[str] | None = None,
        deadline: float,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._key = (tenant_id, actor_id)
        self._hosts = hosts
        self._token_url = token_url
        self._bucket = bucket
        self._deadline = deadline
        self._clock = clock
        self._wall = wall
        self._sleep = sleep
        self._client = httpx.Client(
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(TIMEOUT_SECONDS),
            trust_env=True,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> EgressClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _check_url(self, url: str) -> None:
        if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
            raise EgressRefused("url contains whitespace or control characters")
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise EgressRefused("only https is allowed")
        if "@" in parts.netloc:
            raise EgressRefused("user info in url is not allowed")
        try:
            port = parts.port
        except ValueError:
            raise EgressRefused("invalid port") from None
        if port not in (None, 443):
            raise EgressRefused("only the default https port is allowed")
        if (parts.hostname or "") not in self._hosts:
            raise EgressRefused("host is not in this actor's manifest")

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
    ) -> EgressResponse:
        method = method.upper()
        if method not in READ_METHODS:
            raise EgressRefused("only read methods are allowed")
        return self._send(method, url, headers=headers, params=params)

    def exchange(
        self, url: str, *, headers: Mapping[str, str] | None = None, body: bytes = b""
    ) -> EgressResponse:
        """POST to the manifest's token endpoint, to swap the credential for a token.

        The one non-read request an actor can make, and only to the URL its manifest's
        ``credential.token_url`` names (design §6: GitHub installation tokens, Google
        access tokens). It changes nothing in the source.
        """
        if self._token_url is None or not self._token_url.fullmatch(url):
            raise EgressRefused("only the manifest's token endpoint takes a POST")
        return self._send("POST", url, headers=headers, params=None, body=body)

    def _send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        params: Mapping[str, str] | None,
        body: bytes | None = None,
    ) -> EgressResponse:
        self._check_url(url)
        attempt = 0
        while True:
            if self._clock() >= self._deadline:
                raise EgressFailed("deadline")
            if not self._bucket.take(self._key):
                # A short wait for the next token beats failing a search part-way; a long
                # one, or one that cannot fit before the deadline, still fails at once.
                wait = self._bucket.wait_for(self._key)
                if wait > MAX_LIMITER_WAIT_SECONDS or self._clock() + wait >= self._deadline:
                    raise EgressFailed("rate_limited")
                self._sleep(wait)
                continue
            remaining = max(0.1, min(TIMEOUT_SECONDS, self._deadline - self._clock()))
            try:
                with self._client.stream(
                    method,
                    url,
                    headers=dict(headers or {}),
                    params=dict(params or {}),
                    content=body,
                    timeout=httpx.Timeout(remaining),
                ) as response:
                    status = response.status_code
                    if status in RETRY_STATUSES and attempt < MAX_RETRIES:
                        wait = _retry_after(response.headers.get("retry-after"), self._wall())
                    else:
                        return EgressResponse(
                            status, dict(response.headers), self._read_capped(response)
                        )
            except httpx.TimeoutException:
                raise EgressFailed("timeout") from None
            except httpx.HTTPError:
                raise EgressFailed("network") from None
            attempt += 1
            if wait is None:
                # Our own backoff is capped; a source's Retry-After is honoured as given,
                # and a wait that cannot fit before the deadline ends the request.
                wait = min(MAX_BACKOFF_SECONDS, 0.5 * 2**attempt) * (0.5 + random.random() / 2)  # noqa: S311
            if self._clock() + wait >= self._deadline:
                raise EgressFailed("rate_limited" if status == 429 else "unavailable")
            self._sleep(wait)

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
    ) -> EgressResponse:
        return self.request("GET", url, headers=headers, params=params)

    def _read_capped(self, response: httpx.Response) -> bytes:
        """Read the body within the size cap and the call's deadline.

        httpx's read timeout bounds each wait for data, and is set to at most the time
        left; the deadline is also checked after every chunk, so a source that trickles
        data cannot hold the call past it.
        """
        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
            raise EgressFailed("too_large")
        body = bytearray()
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > MAX_RESPONSE_BYTES:
                raise EgressFailed("too_large")
            if self._clock() >= self._deadline:
                raise EgressFailed("deadline")
        return bytes(body)
