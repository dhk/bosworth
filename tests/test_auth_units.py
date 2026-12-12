"""Unit tests for the key cache and the rate limiter."""

from __future__ import annotations

import asyncio

import pytest

from bosworth.auth.keys import JwksKeySource, parse_jwks
from bosworth.auth.ratelimit import PrincipalRateLimiter
from tests._issuer import FakeClock, SigningKey


def run(coro):
    return asyncio.run(coro)


def test_parse_jwks_keeps_only_rs256_signing_keys():
    good = SigningKey().public_jwk
    enc = {**SigningKey().public_jwk, "use": "enc"}
    es = {**SigningKey().public_jwk, "alg": "ES256"}
    no_kid = {k: v for k, v in SigningKey().public_jwk.items() if k != "kid"}
    oct_key = {"kty": "oct", "kid": "h", "k": "c2VjcmV0"}
    private = {**SigningKey().public_jwk, "d": "AQAB"}
    keys = parse_jwks({"keys": [good, enc, es, no_kid, oct_key, private, "junk"]})
    assert list(keys) == [good["kid"]]


@pytest.mark.parametrize("doc", [{}, {"keys": "nope"}])
def test_parse_jwks_rejects_documents_without_keys(doc):
    with pytest.raises(ValueError):
        parse_jwks(doc)


def test_stale_cache_refreshes_and_keeps_keys_if_refresh_fails():
    clock = FakeClock()
    key = SigningKey()
    state = {"fail": False, "fetches": 0}

    async def fetch():
        state["fetches"] += 1
        if state["fail"]:
            raise OSError("down")
        return {"keys": [key.public_jwk]}

    source = JwksKeySource(fetch, clock=clock, cache_ttl=900)
    assert run(source.get_key(key.kid)) is not None
    clock.advance(901)
    state["fail"] = True
    assert run(source.get_key(key.kid)) is not None  # keeps the last good set
    assert state["fetches"] == 2


def test_rate_limiter_bounds_its_table():
    limiter = PrincipalRateLimiter(1, clock=FakeClock(), max_principals=2)
    assert limiter.check(("i", "a")) is None
    assert limiter.check(("i", "b")) is None
    assert limiter.check(("i", "c")) is None  # evicts "a"
    assert limiter.check(("i", "a")) is None  # "a" starts again full
    assert limiter.check(("i", "a")) == 60


def test_rate_limiter_refuses_zero():
    with pytest.raises(ValueError):
        PrincipalRateLimiter(0)
