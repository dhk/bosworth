"""The lobster deployment files agree with the code (design §4 Deployment, D4, D5, D6).

These cannot prove the units run (that is the runbook's live check), but they catch
the drift that would: a credential name the code does not read, a setting the code
does not know, a unit that runs as root or listens beyond localhost.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from bosworth.app import create_app
from bosworth.config import VAULT_CREDENTIAL_NAME, load_settings

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"
CREDENTIAL = f"{VAULT_CREDENTIAL_NAME}:/etc/credstore.encrypted/{VAULT_CREDENTIAL_NAME}"
HARDENING = {
    "NoNewPrivileges": "yes",
    "CapabilityBoundingSet": "",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "UMask": "0077",
}


def unit(name: str) -> dict[str, list[str]]:
    """``key -> values`` across all sections; systemd allows repeated keys."""
    values: dict[str, list[str]] = {}
    for line in (DEPLOY / "systemd" / name).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        key, _, value = line.partition("=")
        values.setdefault(key.strip(), []).append(value.strip())
    return values


def env_example() -> dict[str, str]:
    pairs = {}
    for line in (DEPLOY / "bosworth.env.example").read_text().splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            pairs[key] = value
    return pairs


@pytest.mark.parametrize("name", ["bosworth.service", "bosworth-backup.service"])
def test_services_run_unprivileged_with_the_vault_credential(name):
    u = unit(name)
    assert u["User"] == ["bosworth"] and u["Group"] == ["bosworth"]
    assert u["LoadCredentialEncrypted"] == [CREDENTIAL]
    assert u["EnvironmentFile"] == ["/etc/bosworth/bosworth.env"]
    for key, value in HARDENING.items():
        assert u.get(key) == [value], key
    assert "Environment" not in u  # settings live in the env file, secrets nowhere here


def test_server_unit_checks_config_before_serving():
    u = unit("bosworth.service")
    assert u["ExecStartPre"] == ["/opt/bosworth/.venv/bin/bosworth check-config"]
    assert u["ExecStart"] == ["/opt/bosworth/.venv/bin/bosworth serve"]
    assert u["Restart"] == ["on-failure"]


def test_backup_runs_nightly_keeping_fourteen_without_network():
    service = unit("bosworth-backup.service")
    assert service["Type"] == ["oneshot"]
    assert service["ExecStart"] == ["/opt/bosworth/.venv/bin/bosworth admin backup --keep 14"]
    assert service["PrivateNetwork"] == ["yes"]
    timer = unit("bosworth-backup.timer")
    assert timer["Persistent"] == ["true"]
    assert timer["OnCalendar"] == ["*-*-* 03:30:00"]


def test_admin_wrapper_uses_the_same_credential_and_settings():
    text = (DEPLOY / "bosworth-admin").read_text()
    assert f"--property=LoadCredentialEncrypted={CREDENTIAL}" in text
    assert "--property=User=bosworth" in text
    assert "--property=EnvironmentFile=/etc/bosworth/bosworth.env" in text
    assert (DEPLOY / "bosworth-admin").stat().st_mode & 0o111


def test_env_example_holds_only_known_settings_and_no_secrets():
    env = env_example()
    known = set(re.findall(r'"(BOSWORTH_[A-Z_]+)"', (ROOT / "src/bosworth/config.py").read_text()))
    known |= {"BOSWORTH_BACKUP_DIR", "PYTHONDONTWRITEBYTECODE"}  # admin.py; Python itself
    assert set(env) <= known
    assert "BOSWORTH_VAULT_KEY_FILE" not in env  # comes from $CREDENTIALS_DIRECTORY
    assert not any(re.search(r"(?i)secret|token|password", k) for k in env)
    assert env["BOSWORTH_HOST"] == "127.0.0.1"  # Funnel is the only way in


def _filled_env() -> dict[str, str]:
    env = {
        k: v.replace("AUTHKIT_DOMAIN", "example-1-staging.authkit.app").replace(
            "TAILNET_HOST", "lobster.example.ts.net"
        )
        for k, v in env_example().items()
    }
    env["CREDENTIALS_DIRECTORY"] = "/run/credentials/bosworth.service"
    return env


def test_env_example_passes_production_checks_once_filled():
    settings = load_settings(_filled_env())
    assert settings.is_production
    assert settings.mount_path == "/bosworth"
    assert settings.vault_key_file == (f"/run/credentials/bosworth.service/{VAULT_CREDENTIAL_NAME}")
    assert settings.port == 8471


def test_local_health_check_answers_on_the_loopback_address(runtime_env):
    # The runbook checks /healthz with curl on 127.0.0.1 before Funnel is set up.
    runtime_env["BOSWORTH_RESOURCE_URL"] = "https://lobster.example.ts.net/bosworth/mcp"
    app = create_app(load_settings(runtime_env))
    with TestClient(app, base_url="http://127.0.0.1:8471") as client:
        assert client.get("/healthz").status_code == 200


def _runbook_blocks(marker: str) -> str:
    text = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```sh\n(.*?)```", text, re.DOTALL)
    (block,) = [b for b in blocks if marker in b]
    return block


@pytest.mark.parametrize("shell", ["bash", "zsh"])
@pytest.mark.parametrize("marker", ["UPDATE STOPPED", "RESTORE STOPPED"])
def test_runbook_block_stops_at_the_first_failed_step(shell, marker, tmp_path):
    # `( set -e; ... ) || echo` silently ignores set -e, so run the real block with a
    # sudo that always fails and check that nothing after the first failure happens.
    if shutil.which(shell) is None:
        pytest.skip(f"{shell} is not installed")
    block = _runbook_blocks(marker).replace("cd /opt/bosworth", "cd .")
    calls = tmp_path / "calls"
    stubs = (
        f'sudo() {{ echo "sudo $*" >> "{calls}"; return 1; }}\n'
        f'curl() {{ echo curl >> "{calls}"; }}\n'
    )
    result = subprocess.run(
        [shell, "-c", stubs + block], cwd=tmp_path, capture_output=True, text=True, timeout=30
    )
    assert marker in result.stdout
    recorded = calls.read_text().splitlines()
    assert len(recorded) == 1, recorded
