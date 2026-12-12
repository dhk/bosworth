"""Bearer JWT verification (design §5.3). Fails closed.

Only the signature is checked by PyJWT; every claim rule is checked here, explicitly,
against an injectable clock, so each rule in the design maps to one readable line and
one test. Any failure raises ``InvalidToken`` and the caller answers with the standard
401 challenge and no further detail.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable
from typing import Any

import jwt
from jwt.exceptions import PyJWTError
from mcp.server.auth.provider import AccessToken

from bosworth.auth.keys import KeySource

ALGORITHM = "RS256"
LEEWAY_SECONDS = 60
ACCEPTED_TYP = frozenset({"at+jwt", "application/at+jwt"})
REJECTED_SUB_PROFILES = frozenset({"ai_agent"})
MAX_TOKEN_LENGTH = 8192

# RFC 6750 b64token.
_TOKEN_RE = re.compile(r"^[A-Za-z0-9\-._~+/]+=*$")


class InvalidToken(Exception):
    """The token must be refused with 401. The message is for logs only."""


def _is_numeric_date(value: Any) -> bool:
    """A finite JSON number. ``inf``/``nan`` (from ``1e999`` or ``NaN``) are refused."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return math.isfinite(value)


def parse_scopes(claims: dict[str, Any]) -> list[str]:
    """Scopes from ``scope`` as a space-separated string (RFC 9068) or a list of strings."""
    raw = claims.get("scope")
    if isinstance(raw, str):
        return [s for s in raw.split(" ") if s]
    if isinstance(raw, list) and all(isinstance(s, str) for s in raw):
        return [s for s in raw if s]
    return []


class JwtVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        resource_url: str,
        keys: KeySource,
        clock: Callable[[], float] = time.time,
        leeway: int = LEEWAY_SECONDS,
    ) -> None:
        self._issuer = issuer
        self._resource = resource_url
        self._keys = keys
        self._clock = clock
        self._leeway = leeway

    async def verify(self, token: str) -> AccessToken:
        if not token or len(token) > MAX_TOKEN_LENGTH or not _TOKEN_RE.match(token):
            raise InvalidToken("malformed token")

        try:
            header = jwt.get_unverified_header(token)
        except PyJWTError as exc:
            raise InvalidToken("malformed header") from exc
        if header.get("alg") != ALGORITHM:
            raise InvalidToken("algorithm not allowed")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidToken("kid missing")
        if "typ" in header:  # present, even as null, means it must say at+jwt
            typ = header["typ"]
            if not isinstance(typ, str) or typ.lower() not in ACCEPTED_TYP:
                raise InvalidToken("typ not at+jwt")

        key = await self._keys.get_key(kid)
        if key is None:
            raise InvalidToken("unknown kid")

        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                options={
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                    "verify_aud": False,
                    "verify_iss": False,
                    "verify_sub": False,
                    "verify_jti": False,
                },
            )
        except PyJWTError as exc:
            raise InvalidToken("signature check failed") from exc

        self._check_claims(claims)
        audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        client_id = claims.get("client_id", claims.get("azp", ""))
        return AccessToken(
            token=token,
            client_id=client_id if isinstance(client_id, str) else "",
            scopes=parse_scopes(claims),
            expires_at=int(claims["exp"]),
            resource=next(a for a in audiences if a == self._resource),
            subject=claims["sub"],
            claims={"iss": claims["iss"]},
        )

    def _check_claims(self, claims: dict[str, Any]) -> None:
        now = self._clock()

        if claims.get("iss") != self._issuer:  # exact string, no normalization
            raise InvalidToken("wrong issuer")

        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if not any(isinstance(a, str) and a == self._resource for a in audiences):
            raise InvalidToken("wrong audience")

        exp = claims.get("exp")
        if not _is_numeric_date(exp) or exp <= now - self._leeway:
            raise InvalidToken("expired or no exp")
        for name in ("nbf", "iat"):
            value = claims.get(name)
            if value is None:
                continue
            if not _is_numeric_date(value) or value > now + self._leeway:
                raise InvalidToken(f"{name} in the future")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise InvalidToken("sub missing")

        if "sub_profile" in claims:
            profile = claims["sub_profile"]
            if not isinstance(profile, str) or profile in REJECTED_SUB_PROFILES:
                raise InvalidToken("agent or malformed sub_profile refused")
