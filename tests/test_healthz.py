from __future__ import annotations

from starlette.testclient import TestClient

from bosworth import __version__
from bosworth.app import create_app
from bosworth.config import load_settings


def client(env) -> TestClient:
    return TestClient(create_app(load_settings(env)))


def test_healthz_ok(runtime_env):
    response = client(runtime_env).get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}
    assert response.headers["cache-control"] == "no-store"


def test_healthz_discloses_no_configuration(runtime_env):
    body = client(runtime_env).get("/healthz").text
    for value in runtime_env.values():
        assert value not in body


def test_healthz_get_only(runtime_env):
    assert client(runtime_env).post("/healthz").status_code == 405


def test_mcp_endpoint_requires_sign_in(runtime_env):
    # Fails before any key lookup, so no JWKS fetch happens.
    assert client(runtime_env).get("/mcp").status_code == 401
