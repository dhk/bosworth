"""Credentials at rest and in logs (design §6.1, decision D6).

* ``Secret`` wraps a credential in memory. Its ``repr`` and ``str`` show no value and
  it cannot be pickled, so a credential cannot slip into a log line, an error message,
  a tool result or a journal summary by accident. ``reveal()`` is the one way out.
* ``Vault`` seals credentials with AES-256-GCM: a fresh 96-bit nonce per row and the
  row's ``tenant_id|connection_id`` as associated data, so a ciphertext copied to
  another row or tenant does not decrypt.
* The vault key comes from a file written by systemd encrypted credentials
  (``$CREDENTIALS_DIRECTORY``), never from the repository, the environment or the
  database. ``load_key`` refuses a file that group or others can read.
* ``scrub`` redacts credential-shaped text; ``install_log_scrubber`` applies it to
  every log record. The canary test (AT-D9) proves it.
"""

from __future__ import annotations

import base64
import binascii
import logging
import os
import re
import stat
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12
MAX_SECRET_BYTES = 16 * 1024
REDACTED = "[redacted]"


class Secret:
    """A credential held in memory. Never printed, never pickled."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret must be non-empty text")
        if len(value.encode("utf-8")) > MAX_SECRET_BYTES:
            raise ValueError("secret is too large")
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Secret is immutable")

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret([redacted])"

    __str__ = __repr__

    def __format__(self, _spec: str) -> str:
        return repr(self)

    def __reduce__(self) -> object:
        raise TypeError("Secret cannot be pickled or copied")

    def __eq__(self, other: object) -> bool:
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]


class VaultError(Exception):
    """The vault key or a sealed credential cannot be used. Holds no secret material."""


_ACL_XATTR = "system.posix_acl_access"
_ACL_VERSION = 2
_ACL_USER, _ACL_GROUP_OBJ, _ACL_GROUP = 0x02, 0x04, 0x08
_ACL_READ = 4


def _acl_reads_only_us(file: Path) -> bool:
    """True if the group bits are an ACL mask that lets only this process's user read.

    systemd hands a credential to a non-root ``User=`` by adding a named-user ACL entry
    (``fd_add_uid_acl_permission`` in its exec-credential.c), so ``stat()`` reports the
    ACL mask in the group bits, ``r--r-----``, though no group can read the file. Any
    read grant to a group, or to another named user, still refuses.
    """
    try:
        raw = os.getxattr(file, _ACL_XATTR)
    except (OSError, AttributeError):
        return False
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from("<I", raw)[0] != _ACL_VERSION:
        return False
    me = os.geteuid()
    for offset in range(4, len(raw), 8):
        tag, perm, ident = struct.unpack_from("<HHI", raw, offset)
        if not perm & _ACL_READ:
            continue
        if tag in (_ACL_GROUP_OBJ, _ACL_GROUP) or (tag == _ACL_USER and ident != me):
            return False
    return True


def load_key(path: str | os.PathLike[str]) -> bytes:
    """Read a 32-byte key file: raw bytes, or base64 of 32 bytes (whitespace ignored)."""
    file = Path(path)
    try:
        info = file.stat()
    except OSError:
        raise VaultError("vault key file cannot be read") from None
    if not stat.S_ISREG(info.st_mode):
        raise VaultError("vault key path is not a regular file")
    if info.st_mode & 0o007 or (info.st_mode & 0o070 and not _acl_reads_only_us(file)):
        raise VaultError("vault key file must not be readable by group or others")
    data = file.read_bytes()
    if len(data) == KEY_BYTES:
        return data
    try:
        decoded = base64.b64decode(b"".join(data.split()), validate=True)
    except (binascii.Error, ValueError):
        decoded = b""
    if len(decoded) != KEY_BYTES:
        raise VaultError("vault key must be 32 bytes, raw or base64")
    return decoded


def _aad(tenant_id: str, connection_id: str) -> bytes:
    return f"{tenant_id}|{connection_id}".encode()


class Vault:
    def __init__(self, key: bytes, *, key_version: int = 1) -> None:
        if len(key) != KEY_BYTES:
            raise VaultError("vault key must be 32 bytes")
        self._aead = AESGCM(key)
        self.key_version = key_version

    def __repr__(self) -> str:
        return f"Vault(key_version={self.key_version})"

    def seal(self, secret: Secret, *, tenant_id: str, connection_id: str) -> tuple[bytes, bytes]:
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._aead.encrypt(
            nonce, secret.reveal().encode("utf-8"), _aad(tenant_id, connection_id)
        )
        return sealed, nonce

    def open(
        self, ciphertext: bytes, nonce: bytes, *, tenant_id: str, connection_id: str
    ) -> Secret:
        try:
            plain = self._aead.decrypt(nonce, ciphertext, _aad(tenant_id, connection_id))
        except (InvalidTag, ValueError):
            raise VaultError("credential cannot be decrypted") from None
        return Secret(plain.decode("utf-8"))


# --- scrubbing -----------------------------------------------------------------

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"),
    # GitHub may mint tokens of other lengths and characters (stateless tokens).
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_.-]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    # Google OAuth access tokens (the Drive actor's one-hour tokens).
    re.compile(r"\bya29\.[A-Za-z0-9._-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"),
    # Todoist tokens are 40 hex characters. So are commit SHAs, which are redacted
    # from logs too; the store keeps them, logs do not need them.
    re.compile(r"\b[0-9a-fA-F]{40}\b"),
)


def scrub(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


_installed = False


_PLAIN_ARGS = (int, float, bool, type(None))


def _scrub_arg(value: object) -> object:
    return value if isinstance(value, _PLAIN_ARGS) else scrub(str(value))


def _scrub_args(args: object) -> object:
    if isinstance(args, tuple):
        return tuple(_scrub_arg(a) for a in args)
    if isinstance(args, dict):
        return {k: _scrub_arg(v) for k, v in args.items()}
    return args


def _scrub_message(record: logging.LogRecord) -> None:
    """Scrub the message, keeping ``msg`` and ``args`` apart where that is safe.

    Some formatters read ``args`` themselves (uvicorn's access log unpacks the tuple),
    so collapsing every record into one string breaks them. Each argument is scrubbed
    on its own, and the parts are kept only if they join into exactly the scrubbed
    whole message. Otherwise (a secret split across the format string and an
    argument, such as ``"Bearer prefix%s"``) the record is collapsed into that one
    scrubbed string.
    """
    try:
        message = scrub(record.getMessage())
    except Exception:
        message = scrub(str(record.msg))
    if isinstance(record.msg, str) and record.args:
        msg, args = scrub(record.msg), _scrub_args(record.args)
        try:
            joined = msg % args
        except Exception:
            joined = None
        if joined == message:
            record.msg, record.args = msg, args
            return
    record.msg = message
    record.args = None


def _scrub_record(record: logging.LogRecord) -> logging.LogRecord:
    _scrub_message(record)
    if record.exc_info:
        record.exc_text = scrub(logging.Formatter().formatException(record.exc_info))
        record.exc_info = None
    if record.stack_info:
        record.stack_info = scrub(record.stack_info)
    return record


def install_log_scrubber() -> None:
    """Scrub every log record as it is created, whichever logger or handler takes it.

    A record factory is used rather than a handler filter because uvicorn and others
    add their own handlers after start-up; the factory covers them all.
    """
    global _installed
    if _installed:
        return
    previous = logging.getLogRecordFactory()

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        return _scrub_record(previous(*args, **kwargs))

    logging.setLogRecordFactory(factory)
    _installed = True
