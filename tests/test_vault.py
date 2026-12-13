"""Credential sealing, the vault key file and log scrubbing (design §6.1)."""

from __future__ import annotations

import base64
import logging
import os
import pickle

import pytest

from bosworth.vault import Secret, Vault, VaultError, install_log_scrubber, load_key, scrub
from tests._actors import canary_github_token
from tests.conftest import write_vault_key


@pytest.fixture
def vault() -> Vault:
    return Vault(os.urandom(32))


def test_seal_and_open_round_trip(vault):
    sealed, nonce = vault.seal(Secret("tok"), tenant_id="tn_a", connection_id="cn_1")
    assert b"tok" not in sealed and len(nonce) == 12
    assert vault.open(sealed, nonce, tenant_id="tn_a", connection_id="cn_1").reveal() == "tok"


def test_each_seal_uses_a_fresh_nonce(vault):
    first = vault.seal(Secret("tok"), tenant_id="tn_a", connection_id="cn_1")
    second = vault.seal(Secret("tok"), tenant_id="tn_a", connection_id="cn_1")
    assert first[1] != second[1] and first[0] != second[0]


@pytest.mark.parametrize(("tenant", "connection"), [("tn_b", "cn_1"), ("tn_a", "cn_2")])
def test_ciphertext_moved_to_another_row_does_not_open(vault, tenant, connection):
    sealed, nonce = vault.seal(Secret("tok"), tenant_id="tn_a", connection_id="cn_1")
    with pytest.raises(VaultError, match="cannot be decrypted"):
        vault.open(sealed, nonce, tenant_id=tenant, connection_id=connection)


def test_wrong_key_does_not_open(vault):
    sealed, nonce = vault.seal(Secret("tok"), tenant_id="tn_a", connection_id="cn_1")
    with pytest.raises(VaultError):
        Vault(os.urandom(32)).open(sealed, nonce, tenant_id="tn_a", connection_id="cn_1")


def test_secret_never_shows_its_value():
    secret = Secret("hunter2-value")
    for text in (repr(secret), str(secret), f"{secret}", f"{secret!r}", f"{[secret]}"):
        assert "hunter2" not in text
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(AttributeError):
        secret._value = "x"


def test_key_file_raw_or_base64(tmp_path):
    raw = load_key(write_vault_key(tmp_path / "raw"))
    assert len(raw) == 32
    b64 = tmp_path / "b64"
    b64.write_text(base64.b64encode(raw).decode() + "\n")
    b64.chmod(0o600)
    assert load_key(b64) == raw


def test_key_file_readable_by_others_is_refused(tmp_path):
    path = write_vault_key(tmp_path / "key")
    os.chmod(path, 0o644)
    with pytest.raises(VaultError, match="group or others"):
        load_key(path)


def _acl(*entries: tuple[int, int, int]) -> bytes:
    """A Linux ``system.posix_acl_access`` value: version 2, then (tag, perm, id)."""
    import struct

    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


_NO_ID = 0xFFFFFFFF


def _systemd_credential_acl(uid: int, *, group_perm: int = 0, extra=()) -> bytes:
    # What systemd's exec-credential.c leaves on a credential for a non-root User=:
    # owner root r--, a named-user entry granting read to the service user, the mask
    # (r--, which stat() reports in the group bits), group and other nothing.
    return _acl(
        (0x01, 4, _NO_ID),  # USER_OBJ r--
        (0x02, 4, uid),  # USER service user r--
        (0x04, group_perm, _NO_ID),  # GROUP_OBJ
        *extra,
        (0x10, 4, _NO_ID),  # MASK r--
        (0x20, 0, _NO_ID),  # OTHER ---
    )


def _fake_xattr(monkeypatch, path, value):
    real = os.getxattr

    def getxattr(target, name, *args, **kwargs):
        if str(target) == str(path) and name == "system.posix_acl_access":
            if value is None:
                raise OSError(61, "No data available")
            return value
        return real(target, name, *args, **kwargs)

    monkeypatch.setattr(os, "getxattr", getxattr)


def test_systemd_credential_with_a_user_acl_is_accepted(tmp_path, monkeypatch):
    # On lobster, systemd grants the service user read access with an ACL, so stat()
    # shows r--r----- (the mask) and the plain mode check refused a private key.
    path = write_vault_key(tmp_path / "key")
    os.chmod(path, 0o440)
    _fake_xattr(monkeypatch, path, _systemd_credential_acl(os.geteuid()))
    assert len(load_key(path)) == 32


@pytest.mark.parametrize(
    "acl",
    [
        pytest.param(lambda uid: _systemd_credential_acl(uid, group_perm=4), id="owning group"),
        pytest.param(
            lambda uid: _systemd_credential_acl(uid, extra=[(0x08, 4, 1234)]), id="named group"
        ),
        pytest.param(lambda uid: _systemd_credential_acl(uid + 1), id="another user"),
        pytest.param(lambda uid: None, id="no acl"),
        pytest.param(lambda uid: b"junk", id="unreadable acl"),
    ],
)
def test_group_bits_without_a_private_acl_are_refused(tmp_path, monkeypatch, acl):
    path = write_vault_key(tmp_path / "key")
    os.chmod(path, 0o440)
    _fake_xattr(monkeypatch, path, acl(os.geteuid()))
    with pytest.raises(VaultError, match="group or others"):
        load_key(path)


@pytest.mark.parametrize("content", [b"short", b"x" * 33, b"not base64 at all!!"])
def test_key_file_of_the_wrong_size_is_refused(tmp_path, content):
    path = tmp_path / "key"
    path.write_bytes(content)
    path.chmod(0o600)
    with pytest.raises(VaultError, match="32 bytes"):
        load_key(path)


def test_missing_key_file_is_refused(tmp_path):
    with pytest.raises(VaultError, match="cannot be read"):
        load_key(tmp_path / "absent")


def _jwt_shaped() -> str:
    part = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"at+jwt"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(b'{"sub":"user_1"}').rstrip(b"=").decode()
    return f"{part}.{body}.c2lnbmF0dXJl"


def _pem() -> str:
    begin, end = "-----BEGIN " + "RSA PRIVATE KEY-----", "-----END " + "RSA PRIVATE KEY-----"
    return f"{begin}\nMIIEpAIBAAKCAQEA\n{end}"


@pytest.mark.parametrize(
    "credential",
    [
        canary_github_token(),
        "github" + "_pat_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3",
        "gh" + "s_" + "0123456789abcdefABCDEF0123456789",
        os.urandom(20).hex(),  # Todoist token shape: 40 hex characters
        _jwt_shaped(),
        _pem(),
    ],
)
def test_scrub_redacts_credential_shapes(credential):
    text = scrub(f"before {credential} after")
    assert credential not in text and "[redacted]" in text
    assert text.startswith("before ") and text.endswith(" after")


def test_scrub_redacts_bearer_headers():
    assert scrub("Authorization: Bearer abc.def-ghi") == "Authorization: [redacted]"


def test_log_scrubber_covers_args_and_tracebacks(caplog):
    install_log_scrubber()
    install_log_scrubber()  # idempotent
    canary = canary_github_token()
    log = logging.getLogger("bosworth.test")
    with caplog.at_level(logging.INFO):
        log.info("token %s", canary)
        try:
            raise RuntimeError(f"failed with {canary}")
        except RuntimeError:
            log.exception("boom")
    assert canary not in caplog.text
    assert "[redacted]" in caplog.text and "RuntimeError" in caplog.text


def test_log_scrubber_keeps_formatter_args_usable(caplog):
    # uvicorn's access formatter unpacks record.args; a collapsed record broke every
    # access log line once the scrubber was on (found in the PR 5 deploy smoke test).
    install_log_scrubber()
    log = logging.getLogger("uvicorn.access.test")
    with caplog.at_level(logging.INFO):
        log.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:1", "GET", "/healthz", "1.1", 200)
    [record] = [r for r in caplog.records if r.name == "uvicorn.access.test"]
    assert record.args == ("127.0.0.1:1", "GET", "/healthz", "1.1", 200)
    assert record.getMessage() == '127.0.0.1:1 - "GET /healthz HTTP/1.1" 200'


def test_log_scrubber_still_catches_secrets_split_across_format_and_args(caplog):
    install_log_scrubber()
    piece = "opaque" + os.urandom(6).hex()  # not credential-shaped by itself
    canary = canary_github_token()
    log = logging.getLogger("bosworth.test")
    with caplog.at_level(logging.INFO):
        log.info("Authorization: Bearer %s", piece)
        log.info("peer %s sent %s", "x", canary)
    assert piece not in caplog.text and canary not in caplog.text


def test_log_scrubber_catches_a_secret_whose_start_sits_in_the_format(caplog):
    # Copilot on PR 18: scrubbing the format string first left the argument's part of
    # a split token visible after "[redacted]".
    install_log_scrubber()
    tail = "opaque" + os.urandom(6).hex()
    log = logging.getLogger("bosworth.test")
    with caplog.at_level(logging.INFO):
        log.info("Authorization: Bearer prefix%s", tail)
    assert tail not in caplog.text
