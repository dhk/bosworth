"""Configuration rules (design §5.3, §13)."""

from __future__ import annotations

import pytest

from bosworth.config import ConfigError, Environment, load_settings


def problems_for(env: dict[str, str]) -> list[str]:
    with pytest.raises(ConfigError) as info:
        load_settings(env)
    return info.value.problems


def test_good_production_config_loads(good_env):
    settings = load_settings(good_env)
    assert settings.is_production
    assert settings.resource_url == "https://bosworth.example.test/mcp"
    assert settings.verifier == "authkit_jwks"
    assert (settings.host, settings.port) == ("127.0.0.1", 8080)


def test_environment_defaults_to_production(good_env):
    del good_env["BOSWORTH_ENV"]
    assert load_settings(good_env).environment is Environment.PRODUCTION


def test_default_production_still_refuses_http(good_env):
    del good_env["BOSWORTH_ENV"]
    good_env["BOSWORTH_RESOURCE_URL"] = "http://bosworth.example.test/mcp"
    assert any("https" in p for p in problems_for(good_env))


def test_unknown_environment_is_refused_and_judged_as_production(good_env):
    good_env["BOSWORTH_ENV"] = "staging"
    good_env["BOSWORTH_VERIFIER"] = "local_test"
    problems = problems_for(good_env)
    assert any("BOSWORTH_ENV" in p for p in problems)
    assert any("test verifier" in p for p in problems)


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "anything"])
def test_test_verifier_flag_refused_in_production(good_env, value):
    good_env["BOSWORTH_TEST_VERIFIER"] = value
    assert any("BOSWORTH_TEST_VERIFIER" in p for p in problems_for(good_env))


@pytest.mark.parametrize("value", ["", "0", "false", "No", "off"])
def test_explicitly_false_test_verifier_flag_is_allowed(good_env, value):
    good_env["BOSWORTH_TEST_VERIFIER"] = value
    assert load_settings(good_env).is_production


def test_unregistered_verifier_refused(good_env):
    good_env["BOSWORTH_VERIFIER"] = "accept_everything"
    assert any("not a registered verifier" in p for p in problems_for(good_env))


def test_test_verifier_refused_in_production(good_env):
    good_env["BOSWORTH_VERIFIER"] = "local_test"
    assert any("test verifier" in p for p in problems_for(good_env))


def test_test_verifier_allowed_outside_production(good_env):
    good_env.update(BOSWORTH_ENV="test", BOSWORTH_VERIFIER="local_test", BOSWORTH_TEST_VERIFIER="1")
    assert load_settings(good_env).verifier == "local_test"


@pytest.mark.parametrize("name", ["BOSWORTH_ISSUER", "BOSWORTH_RESOURCE_URL"])
@pytest.mark.parametrize("missing", [None, "", "   "])
def test_missing_issuer_or_resource_refused(good_env, name, missing):
    if missing is None:
        del good_env[name]
    else:
        good_env[name] = missing
    assert f"{name} is required" in problems_for(good_env)


@pytest.mark.parametrize("name", ["BOSWORTH_ISSUER", "BOSWORTH_RESOURCE_URL", "BOSWORTH_JWKS_URL"])
def test_http_refused_in_production(good_env, name):
    good_env[name] = good_env[name].replace("https://", "http://")
    assert f"{name} must use https in production" in problems_for(good_env)


def test_http_allowed_in_development(good_env):
    good_env.update(
        BOSWORTH_ENV="development",
        BOSWORTH_ISSUER="http://127.0.0.1:9000",
        BOSWORTH_RESOURCE_URL="http://127.0.0.1:8080/mcp",
    )
    assert load_settings(good_env).environment is Environment.DEVELOPMENT


@pytest.mark.parametrize(
    "url",
    [
        "https://bosworth.example.test/mcp/",
        "https://bosworth.example.test/",
        "https://bosworth.example.test",
        "https://bosworth.example.test/mcp?x=1",
        "https://bosworth.example.test/mcp#frag",
        "https://user:pw@bosworth.example.test/mcp",
        "https:///mcp",
        "bosworth.example.test/mcp",
        "ftp://bosworth.example.test/mcp",
        "https://bosworth.example.test/a/b/mcp",
        "https://bosworth.example.test/Bosworth/mcp",
        "https://bosworth.example.test/-x/mcp",
        "https://bosworth.example.test//mcp",
        "https://bosworth.example.test/bosworthmcp",
        "https://bosworth.example.test/bosworth/mcp/",
        "https://bosworth.example.test/bos%2Fworth/mcp",
        "https://bosworth.example.test/../mcp",
    ],
)
def test_resource_url_must_be_canonical(good_env, url):
    good_env["BOSWORTH_RESOURCE_URL"] = url
    assert any(p.startswith("BOSWORTH_RESOURCE_URL") for p in problems_for(good_env))


@pytest.mark.parametrize("port", ["0", "65536", "abc", "-1"])
def test_bad_port_refused(good_env, port):
    good_env["BOSWORTH_PORT"] = port
    assert any("BOSWORTH_PORT" in p for p in problems_for(good_env))


def test_all_problems_reported_together():
    problems = problems_for({"BOSWORTH_TEST_VERIFIER": "1", "BOSWORTH_VERIFIER": "nope"})
    assert len(problems) >= 4


# Gaps found in review of PR 14 (Copilot): each must be a reported problem, not a pass
# or a crash.


@pytest.mark.parametrize("name", ["BOSWORTH_ISSUER", "BOSWORTH_RESOURCE_URL"])
@pytest.mark.parametrize("port", [":bad", ":65536", ":0", ":", ":-1"])
def test_invalid_port_refused(good_env, name, port):
    host = "auth.example.test" if name == "BOSWORTH_ISSUER" else "bosworth.example.test"
    good_env[name] = good_env[name].replace(host, host + port)
    assert f"{name} has an invalid port" in problems_for(good_env)


def test_valid_explicit_port_accepted(good_env):
    good_env["BOSWORTH_RESOURCE_URL"] = "https://bosworth.example.test:8443/mcp"
    assert load_settings(good_env).resource_url == "https://bosworth.example.test:8443/mcp"


@pytest.mark.parametrize("name", ["BOSWORTH_ISSUER", "BOSWORTH_RESOURCE_URL"])
@pytest.mark.parametrize("url", ["https://[broken/mcp", "https://[::1/mcp", "https://]x[/mcp"])
def test_malformed_url_reported_not_raised(good_env, name, url):
    good_env[name] = url
    good_env["BOSWORTH_TEST_VERIFIER"] = "1"
    problems = problems_for(good_env)
    assert f"{name} is not a valid URL" in problems
    assert any("BOSWORTH_TEST_VERIFIER" in p for p in problems)  # other problems kept


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://@bosworth.example.test/mcp", "must not include user info"),
        ("https://:@bosworth.example.test/mcp", "must not include user info"),
        ("https://bosworth.example.test/mcp?", "must not include a query or fragment"),
        ("https://bosworth.example.test/mcp#", "must not include a query or fragment"),
        ("https://bosworth.exam\nple.test/mcp", "whitespace or control characters"),
        ("https://bosworth.example.test/m\tcp", "whitespace or control characters"),
        ("https://bosworth.example.test/mcp\x00", "whitespace or control characters"),
        ("https://bosworth.example .test/mcp", "whitespace or control characters"),
    ],
)
def test_near_miss_resource_urls_refused(good_env, url, expected):
    good_env["BOSWORTH_RESOURCE_URL"] = url
    assert any(expected in p for p in problems_for(good_env))


# ---- PR 2: JWKS URL and rate limit ---------------------------------------------------


def test_jwks_url_required_for_authkit(good_env):
    del good_env["BOSWORTH_JWKS_URL"]
    assert "BOSWORTH_JWKS_URL is required for the authkit_jwks verifier" in problems_for(good_env)


def test_jwks_url_not_required_for_local_test(good_env):
    del good_env["BOSWORTH_JWKS_URL"]
    good_env.update(BOSWORTH_ENV="test", BOSWORTH_VERIFIER="local_test")
    assert load_settings(good_env).jwks_url is None


@pytest.mark.parametrize(
    "url", ["https://auth.example.test/jwks?x=1", "https://u@auth.example.test/jwks", "jwks"]
)
def test_bad_jwks_url_refused(good_env, url):
    good_env["BOSWORTH_JWKS_URL"] = url
    assert any(p.startswith("BOSWORTH_JWKS_URL") for p in problems_for(good_env))


def test_rate_limit_default_and_override(good_env):
    assert load_settings(good_env).rate_limit_per_minute == 60
    good_env["BOSWORTH_RATE_LIMIT_PER_MINUTE"] = "120"
    assert load_settings(good_env).rate_limit_per_minute == 120


@pytest.mark.parametrize("value", ["0", "-1", "100001", "ten", ""])
def test_bad_rate_limit_refused(good_env, value):
    good_env["BOSWORTH_RATE_LIMIT_PER_MINUTE"] = value
    assert any(p.startswith("BOSWORTH_RATE_LIMIT_PER_MINUTE") for p in problems_for(good_env))


@pytest.mark.parametrize("path", [":memory:", "bosworth.db", "./data/b.db"])
def test_database_must_be_an_absolute_file_path(good_env, path):
    good_env["BOSWORTH_DB_PATH"] = path
    assert any("BOSWORTH_DB_PATH must be an absolute path" in p for p in problems_for(good_env))


@pytest.mark.parametrize(
    ("url", "mount"),
    [
        ("https://bosworth.example.test/mcp", ""),
        ("https://lobster.example.ts.net/bosworth/mcp", "/bosworth"),
        ("https://lobster.example.ts.net:8443/mcp", ""),
    ],
)
def test_resource_url_may_sit_under_one_mount_segment(good_env, url, mount):
    # Tailscale Funnel --set-path publishes under a path and strips it (design §4).
    good_env["BOSWORTH_RESOURCE_URL"] = url
    settings = load_settings(good_env)
    assert settings.resource_url == url
    assert settings.mount_path == mount
