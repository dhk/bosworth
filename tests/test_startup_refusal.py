"""AT-B5: the process exits non-zero in production mode for each unsafe configuration.

These run the real entry point in a subprocess, so they prove process behaviour,
not only the loader's return value.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from tests.conftest import GOOD_PRODUCTION_ENV, write_vault_key


def run_cli(env_overrides: dict[str, str | None], *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BOSWORTH_")}
    for key, value in {**GOOD_PRODUCTION_ENV, **env_overrides}.items():
        if value is not None:
            env[key] = value
    return subprocess.run(
        [sys.executable, "-m", "bosworth", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


UNSAFE_PRODUCTION_CONFIGS = {
    "test-verifier flag": {"BOSWORTH_TEST_VERIFIER": "1"},
    "unregistered verifier": {"BOSWORTH_VERIFIER": "accept_everything"},
    "test verifier selected": {"BOSWORTH_VERIFIER": "local_test"},
    "missing issuer": {"BOSWORTH_ISSUER": None},
    "missing resource": {"BOSWORTH_RESOURCE_URL": None},
    "http resource": {"BOSWORTH_RESOURCE_URL": "http://bosworth.example.test/mcp"},
    "malformed resource": {"BOSWORTH_RESOURCE_URL": "https://[broken/mcp"},
    "bad resource port": {"BOSWORTH_RESOURCE_URL": "https://bosworth.example.test:bad/mcp"},
    "empty query delimiter": {"BOSWORTH_RESOURCE_URL": "https://bosworth.example.test/mcp?"},
    "missing JWKS URL": {"BOSWORTH_JWKS_URL": None},
    "http JWKS URL": {"BOSWORTH_JWKS_URL": "http://auth.example.test/oauth2/jwks"},
    "bad rate limit": {"BOSWORTH_RATE_LIMIT_PER_MINUTE": "0"},
}


@pytest.mark.parametrize("command", ["serve", "check-config"])
@pytest.mark.parametrize(
    "overrides", UNSAFE_PRODUCTION_CONFIGS.values(), ids=UNSAFE_PRODUCTION_CONFIGS
)
def test_production_refuses_to_start(command, overrides):
    result = run_cli(overrides, command)
    assert result.returncode == 2
    assert "refusing to start" in result.stderr
    assert "Traceback" not in result.stderr


def test_production_with_env_unset_refuses_test_verifier():
    result = run_cli({"BOSWORTH_ENV": None, "BOSWORTH_TEST_VERIFIER": "1"}, "check-config")
    assert result.returncode == 2


def test_good_production_config_passes_check(tmp_path):
    key = write_vault_key(tmp_path / "key")
    result = run_cli({"BOSWORTH_VAULT_KEY_FILE": key}, "check-config")
    assert result.returncode == 0, result.stderr
    assert "configuration ok (production)" in result.stdout


def test_check_config_refuses_a_vault_key_serve_would_refuse(tmp_path):
    # On lobster, check-config (ExecStartPre) passed and serve then refused the key on
    # every start. The two must agree, so the unit fails at the step that names it.
    key = write_vault_key(tmp_path / "key")
    os.chmod(key, 0o644)
    result = run_cli({"BOSWORTH_VAULT_KEY_FILE": key}, "check-config")
    assert result.returncode == 2
    assert "vault key file must not be readable by group or others" in result.stderr
