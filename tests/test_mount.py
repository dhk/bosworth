"""Bosworth published under a path by a proxy that strips it (design §4 Deployment, PR 5).

On lobster, Tailscale Funnel serves Bosworth at ``https://<host>/bosworth/…`` beside
other services and strips ``/bosworth`` before forwarding, keeping the Host header.
These tests stand in for Funnel: the public URL has the mount, the request that
reaches the app does not. They check what a client like Claude does: post to the
public URL, follow ``resource_metadata`` from the 401, check the document's
``resource`` and find the issuer, then call ``/mcp`` with a token for that resource.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest
from starlette.testclient import TestClient

from bosworth.app import create_app
from bosworth.auth.keys import JwksKeySource
from bosworth.config import load_settings
from tests._issuer import ISSUER, FakeClock, LocalTestIssuer

HOST = "lobster.example.ts.net"
MOUNT = "/bosworth"
PUBLIC = f"https://{HOST}{MOUNT}/mcp"
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


class FunnelLikeProxy:
    """Strips the mount from a public URL the way ``tailscale serve --set-path`` does."""

    def __init__(self, client: TestClient) -> None:
        self.client = client

    def _local(self, url: str) -> str:
        parts = urlsplit(url)
        assert parts.netloc == HOST, "the proxy only answers for its own host"
        assert parts.path.startswith(MOUNT + "/"), f"{url} is outside the mount"
        return parts.path.removeprefix(MOUNT)

    def get(self, url: str):
        return self.client.get(self._local(url))

    def post(self, url: str, **kwargs):
        return self.client.post(self._local(url), **kwargs)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def issuer(clock) -> LocalTestIssuer:
    return LocalTestIssuer(clock)


@pytest.fixture
def proxy(issuer, clock):
    settings = load_settings(
        {
            "BOSWORTH_ENV": "test",
            "BOSWORTH_VERIFIER": "local_test",
            "BOSWORTH_ISSUER": ISSUER,
            "BOSWORTH_RESOURCE_URL": PUBLIC,
        }
    )
    keys = JwksKeySource(issuer.fetch_jwks, clock=clock)
    app = create_app(settings, key_source=keys, clock=clock)
    # Funnel keeps the public Host header, so the app's host check sees the ts.net name.
    with TestClient(app, base_url=f"https://{HOST}") as client:
        yield FunnelLikeProxy(client)


def _metadata_url(response) -> str:
    challenge = response.headers["www-authenticate"]
    return challenge.split('resource_metadata="')[1].split('"')[0]


def test_challenge_points_inside_the_mount(proxy):
    response = proxy.post(PUBLIC, json=LIST_TOOLS, headers=MCP_HEADERS)
    assert response.status_code == 401
    assert _metadata_url(response) == (
        f"https://{HOST}{MOUNT}/.well-known/oauth-protected-resource"
    )
    assert 'scope="bosworth:read"' in response.headers["www-authenticate"]


def test_advertised_metadata_is_reachable_through_the_proxy(proxy):
    url = _metadata_url(proxy.post(PUBLIC, json=LIST_TOOLS, headers=MCP_HEADERS))
    response = proxy.get(url)
    assert response.status_code == 200
    body = response.json()
    assert body["resource"] == PUBLIC  # exactly the URL the client connected to
    assert body["authorization_servers"] == [ISSUER]


def test_rfc_location_is_served_for_a_proxy_that_forwards_it(proxy):
    # The RFC 9728 location sits outside the mount; the runbook's optional second
    # Funnel mount forwards it here unchanged.
    response = proxy.client.get(f"/.well-known/oauth-protected-resource{MOUNT}/mcp")
    assert response.status_code == 200
    assert response.json()["resource"] == PUBLIC


def test_token_for_the_public_url_reaches_mcp(proxy, issuer):
    token = issuer.token(aud=PUBLIC)
    response = proxy.post(
        PUBLIC, json=LIST_TOOLS, headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    assert response.json()["result"]["tools"] == []  # no database: no tools registered


def test_token_for_the_unmounted_url_is_refused(proxy, issuer):
    token = issuer.token(aud=f"https://{HOST}/mcp")
    response = proxy.post(
        PUBLIC, json=LIST_TOOLS, headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_wrong_host_is_refused(proxy, issuer):
    # DNS-rebinding protection still checks the public host behind the proxy.
    token = issuer.token(aud=PUBLIC)
    response = proxy.client.post(
        "/mcp",
        json=LIST_TOOLS,
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}", "Host": "evil.example"},
    )
    assert response.status_code in (400, 421)
