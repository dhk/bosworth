"""Inbound sign-in tests: AT-B1, AT-B2, AT-B3 and AT-F6 (design §15)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from starlette.testclient import TestClient

from bosworth.app import create_app
from bosworth.auth.keys import JwksKeySource
from bosworth.config import load_settings
from tests._issuer import (
    BASE_URL,
    DROP,
    ISSUER,
    RESOURCE,
    FakeClock,
    LocalTestIssuer,
    SigningKey,
)

METADATA_URL = "https://bosworth.example.test/.well-known/oauth-protected-resource/mcp"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

TEST_ENV = {
    "BOSWORTH_ENV": "test",
    "BOSWORTH_VERIFIER": "local_test",
    "BOSWORTH_ISSUER": ISSUER,
    "BOSWORTH_RESOURCE_URL": RESOURCE,
}


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def issuer(clock) -> LocalTestIssuer:
    return LocalTestIssuer(clock)


def make_client(issuer, clock, **env) -> TestClient:
    settings = load_settings({**TEST_ENV, **env})
    keys = JwksKeySource(issuer.fetch_jwks, clock=clock)
    return TestClient(create_app(settings, key_source=keys, clock=clock), base_url=BASE_URL)


@pytest.fixture
def client(issuer, clock):
    with make_client(issuer, clock) as c:
        yield c


def post_mcp(client, token=None, *, path="/mcp", headers=None):
    hdrs = dict(MCP_HEADERS)
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    hdrs.update(headers or {})
    return client.post(path, json=INITIALIZE, headers=hdrs)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unsigned(header: dict, claims: dict, signature: bytes = b"") -> str:
    return ".".join(
        [
            b64url(json.dumps(header).encode()),
            b64url(json.dumps(claims).encode()),
            b64url(signature),
        ]
    )


def assert_challenge(response, *, error: str | None):
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{METADATA_URL}"' in challenge
    assert 'scope="bosworth:read"' in challenge
    if error:
        assert f'error="{error}"' in challenge
    else:
        assert "error=" not in challenge
    assert "error_description" not in challenge


# ---- AT-B1: discovery ---------------------------------------------------------------


def test_unauthenticated_post_gets_401_with_resource_metadata(client):
    assert_challenge(post_mcp(client), error=None)


@pytest.mark.parametrize(
    "path",
    ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"],
)
def test_metadata_document(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    raw = response.text
    assert f'"resource":"{RESOURCE}"' in raw.replace(" ", "")  # byte-for-byte
    body = response.json()
    assert body == {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": ["bosworth:read"],
        "bearer_methods_supported": ["header"],
    }


def test_challenge_metadata_url_serves_the_document(client):
    challenge = post_mcp(client).headers["www-authenticate"]
    url = challenge.split('resource_metadata="')[1].split('"')[0]
    assert client.get(url).json()["resource"] == RESOURCE


def test_metadata_and_healthz_need_no_token(client):
    assert client.get("/healthz").status_code == 200
    assert client.get("/.well-known/oauth-protected-resource").status_code == 200


# ---- AT-B2: token matrix ------------------------------------------------------------


def test_valid_token_gets_200(client, issuer):
    response = post_mcp(client, issuer.token())
    assert response.status_code == 200
    assert response.json()["result"]["serverInfo"]["name"] == "bosworth"


def test_valid_token_without_typ_gets_200(client, issuer):
    token = issuer.token(headers={"typ": None})
    assert post_mcp(client, token).status_code == 200


def test_audience_list_containing_resource_gets_200(client, issuer):
    token = issuer.token(aud=["https://other.example.test", RESOURCE])
    assert post_mcp(client, token).status_code == 200


def test_scope_as_list_gets_200(client, issuer):
    assert post_mcp(client, issuer.token(scope=["openid", "bosworth:read"])).status_code == 200


def test_leeway_allows_small_clock_skew(client, issuer, clock):
    now = int(clock())
    token = issuer.token(exp=now - 30, nbf=now + 30, iat=now + 30)
    assert post_mcp(client, token).status_code == 200


def _bad_tokens(issuer: LocalTestIssuer, clock: FakeClock) -> dict[str, str]:
    now = int(clock())
    good = issuer.token()
    header, payload, sig = good.split(".")
    other_payload = b64url(json.dumps(issuer.claims(sub="someone_else")).encode())
    stranger = SigningKey()
    pub_pem = issuer.active.public_pem
    hs_header = {"alg": "HS256", "kid": issuer.active.kid, "typ": "at+jwt"}
    signing_input = (
        b64url(json.dumps(hs_header).encode()) + "." + b64url(json.dumps(issuer.claims()).encode())
    )
    hs_sig = hmac.new(pub_pem, signing_input.encode(), hashlib.sha256).digest()
    return {
        "malformed": "not-a-jwt",
        "malformed_three_parts": "aaa.bbb.ccc",
        "bad_signature": f"{header}.{payload}.{sig[:-4]}AAAA",
        "tampered_payload": f"{header}.{other_payload}.{sig}",
        "alg_none": unsigned({"alg": "none", "kid": issuer.active.kid}, issuer.claims()),
        "hs256_with_public_key": f"{signing_input}.{b64url(hs_sig)}",
        "unknown_kid": issuer.token(key=stranger),
        "missing_kid": issuer.token(headers={"kid": None}),
        "wrong_iss": issuer.token(iss="https://evil.example.test"),
        "iss_trailing_slash": issuer.token(iss=ISSUER + "/"),
        "wrong_aud": issuer.token(aud="https://other.example.test/mcp"),
        "aud_trailing_slash": issuer.token(aud=RESOURCE + "/"),
        "missing_aud": issuer.token(aud=DROP),
        "expired": issuer.token(exp=now - 61),
        "missing_exp": issuer.token(exp=DROP),
        "nbf_in_future": issuer.token(nbf=now + 120),
        "iat_in_future": issuer.token(iat=now + 120),
        "missing_sub": issuer.token(sub=DROP),
        "empty_sub": issuer.token(sub=""),
        "ai_agent": issuer.token(sub_profile="ai_agent"),
        "wrong_typ": issuer.token(headers={"typ": "JWT"}),
        "signed_by_stranger_with_known_kid": issuer.token(
            key=stranger, headers={"kid": issuer.active.kid}
        ),
    }


BAD_TOKEN_CASES = [
    "malformed",
    "malformed_three_parts",
    "bad_signature",
    "tampered_payload",
    "alg_none",
    "hs256_with_public_key",
    "unknown_kid",
    "missing_kid",
    "wrong_iss",
    "iss_trailing_slash",
    "wrong_aud",
    "aud_trailing_slash",
    "missing_aud",
    "expired",
    "missing_exp",
    "nbf_in_future",
    "iat_in_future",
    "missing_sub",
    "empty_sub",
    "ai_agent",
    "wrong_typ",
    "signed_by_stranger_with_known_kid",
]


@pytest.mark.parametrize("case", BAD_TOKEN_CASES)
def test_bad_token_gets_401(client, issuer, clock, case):
    token = _bad_tokens(issuer, clock)[case]
    assert_challenge(post_mcp(client, token), error="invalid_token")


def test_no_token_gets_401(client):
    assert_challenge(post_mcp(client), error=None)


@pytest.mark.parametrize("value", ["Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Token abc"])
def test_non_bearer_authorization_gets_401(client, value):
    response = client.post("/mcp", json=INITIALIZE, headers={**MCP_HEADERS, "Authorization": value})
    assert response.status_code == 401


def test_token_in_query_string_gets_401_even_when_valid(client, issuer):
    token = issuer.token()
    assert_challenge(post_mcp(client, path=f"/mcp?access_token={token}"), error="invalid_request")
    assert_challenge(
        post_mcp(client, token, path=f"/mcp?access_token={token}"), error="invalid_request"
    )


def test_two_authorization_headers_get_401(client, issuer):
    token = issuer.token()
    response = client.post(
        "/mcp",
        content=json.dumps(INITIALIZE),
        headers=[
            ("accept", MCP_HEADERS["Accept"]),
            ("content-type", "application/json"),
            ("authorization", f"Bearer {token}"),
            ("authorization", f"Bearer {token}"),
        ],
    )
    assert response.status_code == 401


def test_paths_below_mcp_are_gated(client):
    assert client.get("/mcp/anything").status_code == 401


def test_key_rotation(client, issuer, clock):
    assert post_mcp(client, issuer.token()).status_code == 200
    retired = issuer.rotate()
    old_token = issuer.token(key=retired)
    clock.advance(61)  # past the refetch limit
    assert post_mcp(client, issuer.token()).status_code == 200  # unknown kid → refetch
    assert_challenge(post_mcp(client, old_token), error="invalid_token")


def test_unknown_kid_refetch_is_limited_to_once_a_minute(client, issuer, clock):
    assert post_mcp(client, issuer.token()).status_code == 200
    fetches = issuer.fetches
    stranger = SigningKey()
    clock.advance(60)
    for _ in range(5):
        assert post_mcp(client, issuer.token(key=stranger)).status_code == 401
    assert issuer.fetches == fetches + 1
    clock.advance(30)
    assert post_mcp(client, issuer.token(key=stranger)).status_code == 401
    assert issuer.fetches == fetches + 1
    clock.advance(31)
    assert post_mcp(client, issuer.token(key=stranger)).status_code == 401
    assert issuer.fetches == fetches + 2


def test_jwks_fetch_failure_denies(issuer, clock):
    issuer.fail_fetch = True
    with make_client(issuer, clock) as c:
        assert_challenge(post_mcp(c, issuer.token()), error="invalid_token")


def test_rotation_before_refetch_window_denies_new_key(client, issuer, clock):
    assert post_mcp(client, issuer.token()).status_code == 200
    issuer.rotate()
    assert post_mcp(client, issuer.token()).status_code == 401  # refetch not yet allowed
    clock.advance(60)
    assert post_mcp(client, issuer.token()).status_code == 200


# Copilot review on PR 15: odd but validly signed tokens are refused with 401, never 500.
@pytest.mark.parametrize(
    "claims",
    [
        {"exp": 1e999},
        {"exp": float("nan")},
        {"nbf": float("inf")},
        {"iat": float("nan")},
        {"exp": True},
        {"exp": "9999999999"},
        {"sub_profile": ["ai_agent"]},
        {"sub_profile": {"kind": "ai_agent"}},
        {"sub_profile": 1},
        {"sub_profile": None},
    ],
    ids=repr,
)
def test_malformed_signed_claims_get_401(client, issuer, claims):
    assert_challenge(post_mcp(client, issuer.token(**claims)), error="invalid_token")


def test_ordinary_sub_profile_is_allowed(client, issuer):
    assert post_mcp(client, issuer.token(sub_profile="user")).status_code == 200


def test_null_typ_gets_401(client, issuer):
    header = {"alg": "RS256", "kid": issuer.active.kid, "typ": None}
    signing_input = (
        b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(issuer.claims()).encode())
    )
    signature = issuer.active.private.sign(
        signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    token = f"{signing_input}.{b64url(signature)}"
    assert_challenge(post_mcp(client, token), error="invalid_token")


@pytest.mark.parametrize("spaces", [1, 2, 3])
def test_bearer_allows_one_or_more_spaces(client, issuer, spaces):
    value = "Bearer" + " " * spaces + issuer.token()
    response = client.post("/mcp", json=INITIALIZE, headers={**MCP_HEADERS, "Authorization": value})
    assert response.status_code == 200


def test_unexpected_verifier_error_is_401_not_500(client, monkeypatch):
    from bosworth.auth.verifier import JwtVerifier

    async def boom(self, token):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(JwtVerifier, "verify", boom)
    assert_challenge(post_mcp(client, "abc.def.ghi"), error="invalid_token")


# ---- AT-B3: scope -------------------------------------------------------------------


@pytest.mark.parametrize("scope", ["openid profile", "", "bosworth:readx", "bosworth:write", DROP])
def test_missing_scope_gets_403(client, issuer, scope):
    response = post_mcp(client, issuer.token(scope=scope))
    assert response.status_code == 403
    challenge = response.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge
    assert 'scope="bosworth:read"' in challenge
    assert f'resource_metadata="{METADATA_URL}"' in challenge


# ---- AT-F6: rate limit --------------------------------------------------------------


def test_rate_limit_per_principal(issuer, clock):
    with make_client(issuer, clock, BOSWORTH_RATE_LIMIT_PER_MINUTE="3") as c:
        alice = issuer.token(sub="alice")
        bob = issuer.token(sub="bob")
        for _ in range(3):
            assert post_mcp(c, alice).status_code == 200
        limited = post_mcp(c, alice)
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1
        assert post_mcp(c, bob).status_code == 200  # others unaffected
        clock.advance(20)  # one request's worth refills at 3/minute
        assert post_mcp(c, alice).status_code == 200
        assert post_mcp(c, alice).status_code == 429


def test_rate_limit_is_keyed_by_issuer_and_subject_not_token(issuer, clock):
    with make_client(issuer, clock, BOSWORTH_RATE_LIMIT_PER_MINUTE="2") as c:
        assert post_mcp(c, issuer.token(sub="alice")).status_code == 200
        assert post_mcp(c, issuer.token(sub="alice", client_id="other")).status_code == 200
        assert post_mcp(c, issuer.token(sub="alice")).status_code == 429


# ---- wiring -------------------------------------------------------------------------


def test_injected_keys_refused_for_real_verifier(issuer, clock, good_env):
    from bosworth.config import ConfigError

    with pytest.raises(ConfigError):
        create_app(load_settings(good_env), key_source=JwksKeySource(issuer.fetch_jwks))


def test_local_test_without_keys_refused():
    from bosworth.config import ConfigError

    with pytest.raises(ConfigError):
        create_app(load_settings(TEST_ENV))


def test_wrong_host_header_is_refused(client, issuer):
    response = post_mcp(client, issuer.token(), headers={"Host": "evil.example.test"})
    assert response.status_code in (400, 421)
