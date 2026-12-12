"""A local test issuer: its own RSA keys, its own JWKS, and tokens shaped like AuthKit's.

Nothing here talks to a network or to AuthKit. Keys are generated per test run.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "https://issuer.example.test"
RESOURCE = "https://bosworth.example.test/mcp"
BASE_URL = "https://bosworth.example.test"
SCOPE = "bosworth:read"


class FakeClock:
    def __init__(self, start: float | None = None) -> None:
        self.now = time.time() if start is None else start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class SigningKey:
    def __init__(self) -> None:
        self.kid = uuid.uuid4().hex
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    @property
    def public_jwk(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.private.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return jwk

    @property
    def public_pem(self) -> bytes:
        return self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )


class LocalTestIssuer:
    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.active = SigningKey()
        self.published = [self.active]
        self.fetches = 0
        self.fail_fetch = False

    async def fetch_jwks(self) -> dict[str, Any]:
        self.fetches += 1
        if self.fail_fetch:
            raise OSError("issuer unreachable")
        return {"keys": [k.public_jwk for k in self.published]}

    def rotate(self, *, keep_old: bool = False) -> SigningKey:
        old = self.active
        self.active = SigningKey()
        self.published = [old, self.active] if keep_old else [self.active]
        return old

    def claims(self, **overrides: Any) -> dict[str, Any]:
        now = int(self.clock())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "sub": "user_owner",
            "aud": RESOURCE,
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "scope": SCOPE,
            "client_id": "client_test",
        }
        for name, value in overrides.items():
            if value is _DROP:
                claims.pop(name, None)
            else:
                claims[name] = value
        return claims

    def token(
        self,
        *,
        key: SigningKey | None = None,
        headers: dict[str, Any] | None = None,
        **claim_overrides: Any,
    ) -> str:
        key = key or self.active
        hdrs = {"kid": key.kid, "typ": "at+jwt"}
        hdrs.update(headers or {})
        # None drops a header (PyJWT itself drops a falsy "typ" instead of writing "JWT").
        hdrs = {k: v for k, v in hdrs.items() if v is not None or k == "typ"}
        return jwt.encode(
            self.claims(**claim_overrides), key.private, algorithm="RS256", headers=hdrs
        )


_DROP = object()
DROP = _DROP
