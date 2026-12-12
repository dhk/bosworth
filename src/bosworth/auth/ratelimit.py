"""Per-principal request rate limit (design §12 threat table; AT-F6).

A token bucket per principal ``(iss, sub)``: capacity ``per_minute``, refilled at
``per_minute / 60`` tokens per second. The table of buckets is bounded; when it is full
the least recently used principal is dropped (it simply starts again with a full bucket).
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Callable

Principal = tuple[str, str]

DEFAULT_MAX_PRINCIPALS = 10_000


class PrincipalRateLimiter:
    def __init__(
        self,
        per_minute: int,
        *,
        clock: Callable[[], float] = time.time,
        max_principals: int = DEFAULT_MAX_PRINCIPALS,
    ) -> None:
        if per_minute < 1:
            raise ValueError("per_minute must be at least 1")
        self._capacity = float(per_minute)
        self._rate = per_minute / 60.0
        self._clock = clock
        self._max = max_principals
        self._buckets: OrderedDict[Principal, tuple[float, float]] = OrderedDict()

    def check(self, principal: Principal) -> int | None:
        """Spend one request for ``principal``. Return ``None`` if allowed, else the
        whole number of seconds to wait (for ``Retry-After``)."""
        now = self._clock()
        tokens, stamp = self._buckets.pop(principal, (self._capacity, now))
        tokens = min(self._capacity, tokens + max(0.0, now - stamp) * self._rate)
        if tokens >= 1.0:
            self._buckets[principal] = (tokens - 1.0, now)
            self._trim()
            return None
        self._buckets[principal] = (tokens, now)
        self._trim()
        return max(1, math.ceil((1.0 - tokens) / self._rate))

    def _trim(self) -> None:
        while len(self._buckets) > self._max:
            self._buckets.popitem(last=False)
