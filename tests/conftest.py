from __future__ import annotations

import pytest

GOOD_PRODUCTION_ENV = {
    "BOSWORTH_ENV": "production",
    "BOSWORTH_VERIFIER": "authkit_jwks",
    "BOSWORTH_ISSUER": "https://auth.example.test",
    "BOSWORTH_RESOURCE_URL": "https://bosworth.example.test/mcp",
    "BOSWORTH_JWKS_URL": "https://auth.example.test/oauth2/jwks",
}


@pytest.fixture
def good_env() -> dict[str, str]:
    return dict(GOOD_PRODUCTION_ENV)
