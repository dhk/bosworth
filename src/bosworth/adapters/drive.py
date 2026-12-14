"""Read-only Google Drive adapter (design §6, §12; decision D7).

Bosworth holds a service account's JSON key. It never holds a long-lived token: on use
it signs a short JWT with the key and swaps it at Google's token endpoint (the one POST
the manifest names, ``credential.token_url``) for a one-hour access token with the
``drive.readonly`` scope. A token Google returns with any other scope is refused and
never used. The service account sees only what the owner shares with it: one pilot
folder, as Viewer.

Requests go through the ``EgressClient``: GETs to ``www.googleapis.com`` only, and every
GET goes through ``_get``, which refuses any path outside ``READ_ENDPOINTS`` (AT-D14).
File and folder IDs are checked against Drive's shape before they go into a URL or a
query, and search text is stripped of quotes and backslashes, so text in a document
cannot steer a request (AT-D11).

The pack decides where it may read, not the adapter and not Google (AT-D16):

* a file is in the pack when one of its parents is a folder on the tenant's allowlist
  (v0.1 reads the folder's direct children, not its subfolders);
* a folder is in the pack when it is itself on the allowlist.

What it reads:

* ``check``: mints a token, then reads each pack folder. A key Google refuses, or a pack
  folder the service account cannot read (not shared, or not a folder), is
  ``unauthorized``. The account boundary is the service account's address.
* ``search``: ``files.list`` for the text as a phrase (``fullText contains``) among the
  untrashed children of the pack folders. Each hit's parents are checked again.
* ``fetch``: a file or folder by ID.

A file's text is read for the request only, to find identifiers and links, and is
never stored (D12): Google Docs are exported as plain text, Sheets as a zip of HTML
pages (every tab), and plain text files are downloaded. Other files are read by name
alone. ``head_revision_id`` is
``None`` for Google Docs, Sheets and Slides: Drive gives it only for files with binary
content, and ``modified_time`` marks their changes.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import threading
import time
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from bosworth.actors.contract import (
    AdapterContext,
    CheckResult,
    OutsidePack,
    SearchResult,
    SourceError,
    SourceObject,
)
from bosworth.actors.egress import EgressFailed, EgressResponse
from bosworth.adapters._text import identifiers_in, links_in
from bosworth.vault import Secret

ACTOR_ID = "drive"
API = "https://www.googleapis.com/drive/v3"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"  # noqa: S105 - a URL
SCOPE = "https://www.googleapis.com/auth/drive.readonly"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"

FOLDER = "application/vnd.google-apps.folder"
SHORTCUT = "application/vnd.google-apps.shortcut"
DOCUMENT = "application/vnd.google-apps.document"
SPREADSHEET = "application/vnd.google-apps.spreadsheet"
# How each kind of file's text is read: (export MIME type, or None to download it).
_TEXT: Mapping[str, str | None] = {
    DOCUMENT: "text/plain",
    SPREADSHEET: "application/zip",  # every tab as HTML; text/csv holds the first only
    "text/plain": None,
    "text/markdown": None,
    "text/csv": None,
}

_ID = re.compile(r"^[A-Za-z0-9_-]{10,100}$")
_EMAIL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9][a-z0-9.-]{0,252}\.gserviceaccount\.com$")
_LINK_ID = re.compile(
    r"^/(?:document/d|spreadsheets/d|file/d|drive/folders)/([A-Za-z0-9_-]{10,100})(?:/(?:edit|view))?$"
)
_LINK_KIND = {"document": "file", "spreadsheets": "file", "file": "file", "drive": "folder"}

_I = r"[A-Za-z0-9_-]{10,100}"
# The only paths this adapter may GET, on www.googleapis.com. The token endpoint is the
# manifest's ``credential.token_url``; nothing else is ever POSTed.
READ_ENDPOINTS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/drive/v3/files$"),
    re.compile(rf"^/drive/v3/files/{_I}$"),
    re.compile(rf"^/drive/v3/files/{_I}/export$"),
)
_FIELDS = "id,name,mimeType,modifiedTime,trashed,parents,headRevisionId"
_DRIVES = {"supportsAllDrives": "true"}

MAX_QUERY = 200
MAX_SHEET_TEXT = 2 * 1024 * 1024  # a sheet's unpacked HTML, all tabs, read at most
# Google's reasons for refusing a viewer the bytes of a file they can see. Only these mean
# "read it by name"; any other 401 or 403 is the connection's problem.
_NOT_DOWNLOADABLE = frozenset(
    {"cannotDownloadFile", "cannotExportFile", "cannotDownloadAbusiveFile", "fileNotDownloadable"}
)
PAGE = 100
JWT_LIFETIME = 3600  # Google's largest: exp at most one hour after iat
REFRESH_MARGIN = 300
MAX_CACHED = 64


class CredentialProblem(ValueError):
    """The stored credential is not a service account's JSON key.

    The message says which part is wrong, never what it holds.
    """


@dataclass(frozen=True, slots=True)
class ServiceAccount:
    client_email: str
    key_id: str
    key: rsa.RSAPrivateKey = field(repr=False)


def parse_credential(secret: Secret) -> ServiceAccount:
    """The JSON key file Google Cloud downloads for a service account, as it is."""
    try:
        data = json.loads(secret.reveal())
    except ValueError:
        raise CredentialProblem("expected the service account's JSON key file") from None
    if not isinstance(data, dict) or data.get("type") != "service_account":
        raise CredentialProblem('expected a JSON key whose "type" is "service_account"')
    email = data.get("client_email")
    if not (isinstance(email, str) and _EMAIL.match(email.lower())):
        raise CredentialProblem('"client_email" must be a service account address')
    key_id = data.get("private_key_id")
    if not (isinstance(key_id, str) and re.fullmatch(r"[0-9a-f]{16,64}", key_id)):
        raise CredentialProblem('"private_key_id" is missing or malformed')
    pem = data.get("private_key")
    if not isinstance(pem, str):
        raise CredentialProblem('"private_key" is missing')
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise CredentialProblem('"private_key" is not a readable private key') from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialProblem('"private_key" must be the RSA key Google generated')
    return ServiceAccount(email.lower(), key_id, key)


@dataclass(frozen=True, slots=True)
class _Token:
    value: Secret = field(repr=False)
    expires: float  # epoch seconds
    scopes: tuple[str, ...]


_TOKENS: dict[tuple[object, ...], _Token] = {}
_LOCK = threading.Lock()
_now = time.time  # replaced in tests


def clear_tokens() -> None:
    """Forget cached tokens (tests, and a process that reconnects)."""
    with _LOCK:
        _TOKENS.clear()


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _json(response: EgressResponse) -> Any:
    try:
        return json.loads(response.content)
    except ValueError:
        raise SourceError("unexpected") from None


def _error_reasons(response: EgressResponse) -> set[str]:
    try:
        errors = json.loads(response.content)["error"]["errors"]
        return {
            e["reason"] for e in errors if isinstance(e, dict) and isinstance(e.get("reason"), str)
        }
    except (ValueError, KeyError, TypeError):
        return set()


def _rate_limited(response: EgressResponse) -> bool:
    return bool(_error_reasons(response) & {"rateLimitExceeded", "userRateLimitExceeded"})


class _NotDownloadable(SourceError):
    """The file is visible but its owner stopped viewers downloading or exporting it.
    Anywhere else this reads as ``unauthorized``; ``_body`` reads the file by name."""

    def __init__(self) -> None:
        super().__init__("unauthorized")


class _SheetText(HTMLParser):
    """The cell text and link targets of the HTML pages in a sheet's zip export."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("style", "script"):
            self._skip += 1
        elif tag == "a":
            self.parts.extend(f" {v} " for k, v in attrs if k == "href" and v)
        elif tag in ("tr", "br", "p", "div"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "script") and self._skip:
            self._skip -= 1
        elif tag == "td":
            self.parts.append(",")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def _sheet_text(content: bytes) -> str:
    """Every tab's text from Google's zip export of a sheet; ``""`` if the archive is
    unreadable or would unpack past MAX_SHEET_TEXT (read by name, as for a large file)."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            pages = [i for i in archive.infolist() if i.filename.lower().endswith(".html")]
            if sum(i.file_size for i in pages) > MAX_SHEET_TEXT:
                return ""
            out: list[str] = []
            for info in sorted(pages, key=lambda i: i.filename):
                with archive.open(info) as page:
                    raw = page.read(MAX_SHEET_TEXT + 1)  # file_size is the archive's claim
                if len(raw) > MAX_SHEET_TEXT:
                    return ""
                parser = _SheetText()
                parser.feed(raw.decode("utf-8", errors="replace"))
                out.append("".join(parser.parts))
            return "\f".join(out)
    except (zipfile.BadZipFile, OSError, EOFError):
        return ""


def _status_error(response: EgressResponse) -> SourceError:
    status = response.status_code
    if status == 403 and _error_reasons(response) & _NOT_DOWNLOADABLE:
        return _NotDownloadable()
    if status == 429 or (status == 403 and _rate_limited(response)):
        return SourceError("rate_limited")  # rate limited, not refused
    if status in (401, 403):
        return SourceError("unauthorized")
    if status in (404, 410):
        return SourceError("not_found")
    return SourceError("http_error")


def _link(file_id: str, mime: str) -> str:
    """The canonical link, in a shape the manifest recognises, never one from Drive."""
    if mime == FOLDER:
        return f"https://drive.google.com/drive/folders/{file_id}"
    if mime == DOCUMENT:
        return f"https://docs.google.com/document/d/{file_id}/edit"
    if mime == SPREADSHEET:
        return f"https://docs.google.com/spreadsheets/d/{file_id}/edit"
    return f"https://drive.google.com/file/d/{file_id}/view"


class DriveAdapter:
    actor_id = ACTOR_ID
    egress_hosts = frozenset({"www.googleapis.com", "oauth2.googleapis.com"})

    # -- credential ----------------------------------------------------------------

    def validate_credential(self, secret: Secret) -> str | None:
        """What is wrong with a credential before it is stored, or ``None``."""
        try:
            parse_credential(secret)
        except CredentialProblem as exc:
            return str(exc)
        return None

    def _assertion(self, account: ServiceAccount) -> str:
        now = int(_now())
        claims = {
            "iss": account.client_email,
            "scope": SCOPE,
            "aud": TOKEN_ENDPOINT,
            "iat": now - 30,
            "exp": now - 30 + JWT_LIFETIME,
        }
        return jwt.encode(claims, account.key, algorithm="RS256", headers={"kid": account.key_id})

    def _cache_key(self, ctx: AdapterContext) -> tuple[object, ...]:
        fingerprint = hashlib.sha256(ctx.credential.reveal().encode("utf-8")).hexdigest()
        return (ctx.tenant_id, ctx.connection_id, fingerprint)

    def _token(self, ctx: AdapterContext, *, fresh: bool = False) -> _Token:
        key = self._cache_key(ctx)
        with _LOCK:
            cached = _TOKENS.get(key)
        if cached is not None and not fresh and cached.expires - _now() > REFRESH_MARGIN:
            return cached
        try:
            account = parse_credential(ctx.credential)
        except CredentialProblem:
            raise SourceError("unauthorized") from None
        body = urlencode({"grant_type": GRANT_TYPE, "assertion": self._assertion(account)})
        response = ctx.http.exchange(
            TOKEN_ENDPOINT,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "bosworth",
            },
            body=body.encode("ascii"),
        )
        if response.status_code in (400, 401, 403):
            # invalid_grant (a deleted or disabled key), invalid_client and the like.
            raise SourceError("unauthorized")
        if response.status_code != 200:
            raise _status_error(response)  # rate limited, or an HTTP error
        data = _json(response)
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            raise SourceError("unexpected")
        if _text(data.get("token_type")).lower() != "bearer":
            raise SourceError("unexpected")
        scopes = tuple(sorted(_text(data.get("scope")).split())) or (SCOPE,)
        if set(scopes) != {SCOPE}:
            raise SourceError("unexpected")  # never use a token that can do more than read
        lifetime = data.get("expires_in")
        lifetime = lifetime if isinstance(lifetime, int) and 0 < lifetime <= 3600 else 3000
        token = _Token(Secret(data["access_token"]), _now() + lifetime, scopes)
        with _LOCK:
            if len(_TOKENS) >= MAX_CACHED and key not in _TOKENS:
                _TOKENS.pop(next(iter(_TOKENS)))
            _TOKENS[key] = token
        return token

    def _forget(self, ctx: AdapterContext) -> None:
        with _LOCK:
            _TOKENS.pop(self._cache_key(ctx), None)

    # -- transport -----------------------------------------------------------------

    def _request(self, ctx: AdapterContext, path: str, params: Mapping[str, str]) -> EgressResponse:
        if not any(rule.match(path) for rule in READ_ENDPOINTS):
            raise SourceError("unexpected")  # a path outside the read list is a bug
        for attempt in (0, 1):
            token = self._token(ctx, fresh=attempt == 1)
            response = ctx.http.get(
                f"https://www.googleapis.com{path}",
                headers={
                    "Authorization": f"Bearer {token.value.reveal()}",
                    "User-Agent": "bosworth",
                },
                params=params,
            )
            if response.status_code == 401 and attempt == 0:
                self._forget(ctx)  # revoked or expired early: mint once more
                continue
            if response.status_code != 200:
                if response.status_code == 401:
                    self._forget(ctx)
                raise _status_error(response)
            return response
        raise SourceError("unauthorized")  # pragma: no cover - the loop always returns

    def _get(self, ctx: AdapterContext, path: str, params: Mapping[str, str]) -> Any:
        return _json(self._request(ctx, path, params))

    def _metadata(self, ctx: AdapterContext, file_id: str) -> dict[str, Any]:
        raw = self._get(ctx, f"/drive/v3/files/{file_id}", {"fields": _FIELDS, **_DRIVES})
        if not isinstance(raw, dict) or raw.get("id") != file_id:
            raise SourceError("unexpected")
        return raw

    # -- the pack ------------------------------------------------------------------

    def _folders(self, ctx: AdapterContext) -> list[str]:
        return sorted(v for v in ctx.allowlist if isinstance(v, str) and _ID.match(v))

    def _pack_parent(self, ctx: AdapterContext, raw: Mapping[str, Any]) -> str | None:
        parents = raw.get("parents")
        folders = set(self._folders(ctx))
        for parent in parents if isinstance(parents, list) else []:
            if parent in folders:
                return parent
        return None

    # -- operations ----------------------------------------------------------------

    def check(self, ctx: AdapterContext) -> CheckResult:
        try:
            account = parse_credential(ctx.credential)
            token = self._token(ctx)
            for folder in self._folders(ctx):
                raw = self._metadata(ctx, folder)
                if raw.get("mimeType") != FOLDER or raw.get("trashed") is True:
                    return CheckResult("unauthorized")
        except CredentialProblem:
            return CheckResult("unauthorized")
        except SourceError as exc:
            if exc.reason in ("unauthorized", "not_found"):
                return CheckResult("unauthorized")
            return CheckResult("unreachable")
        return CheckResult("ok", account_boundary=account.client_email, scopes=token.scopes)

    def parse_link(self, kind: str, path: str) -> str | None:
        """The file or folder ID in a Drive or Docs path the manifest recognises."""
        match = _LINK_ID.match(path)
        if match is None:
            return None
        if _LINK_KIND.get(path.split("/")[1]) != kind:
            return None
        return match.group(1)

    def search(self, ctx: AdapterContext, text: str, *, limit: int = 20) -> SearchResult:
        needle = " ".join(re.sub(r"[\"'\\\x00-\x1f\x7f]", " ", text or "").split())
        if not needle or len(needle) > MAX_QUERY:
            return SearchResult(())
        folders = self._folders(ctx)
        if not folders:
            return SearchResult(())
        parents = " or ".join(f"'{f}' in parents" for f in folders)
        query = f"fullText contains '\"{needle}\"' and trashed = false and ({parents})"
        found: list[SourceObject] = []
        try:
            body = self._get(
                ctx,
                "/drive/v3/files",
                {
                    "q": query,
                    "fields": f"nextPageToken,incompleteSearch,files({_FIELDS})",
                    "pageSize": str(max(1, min(limit, PAGE))),
                    "includeItemsFromAllDrives": "true",
                    **_DRIVES,
                },
            )
            files = body.get("files") if isinstance(body, dict) else None
            if not isinstance(files, list):
                raise SourceError("unexpected")
            partial = bool(body.get("nextPageToken")) or bool(body.get("incompleteSearch"))
            why: str | None = None  # the first reason a hit could not be read
            for index, raw in enumerate(files):
                if not isinstance(raw, dict):
                    continue
                container = self._pack_parent(ctx, raw)
                file_id = raw.get("id")
                if container is None or not (isinstance(file_id, str) and _ID.match(file_id)):
                    continue  # outside the pack: Google's answer, not ours to trust
                if raw.get("mimeType") in (FOLDER, SHORTCUT) or raw.get("trashed") is True:
                    continue
                try:
                    found.append(self._file(ctx, raw, container))
                except SourceError as exc:
                    if exc.reason == "unauthorized":
                        raise  # the connection needs attention, not a partial answer
                    if exc.reason == "rate_limited":
                        # Google asked us to stop: reading more files would be refused too.
                        if not found:
                            raise
                        return SearchResult(tuple(found), partial=True, stopped_by="rate_limited")
                    if exc.reason != "not_found":
                        partial, why = True, why or exc.reason
                    continue
                if len(found) >= limit:
                    more = partial or index < len(files) - 1
                    return SearchResult(tuple(found), partial=more, stopped_by=why)
        except EgressFailed as exc:
            if not found:
                raise  # nothing read: the source failed, it did not answer in part
            return SearchResult(tuple(found), partial=True, stopped_by=exc.reason)
        return SearchResult(tuple(found), partial=partial, stopped_by=why)

    def fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, *, link: str | None = None
    ) -> SourceObject:
        if not (isinstance(native_id, str) and _ID.match(native_id)):
            raise SourceError("not_found")
        if kind == "folder":
            ctx.require_in_pack(native_id, link=link)
            raw = self._metadata(ctx, native_id)
            if raw.get("mimeType") != FOLDER:
                raise SourceError("not_found")
            return SourceObject(
                actor_id=ACTOR_ID,
                kind="folder",
                native_id=native_id,
                container=native_id,
                title=_text(raw.get("name")),
                link=_link(native_id, FOLDER),
                state={
                    "modified_time": raw.get("modifiedTime")
                    if isinstance(raw.get("modifiedTime"), str)
                    else None,
                    "trashed": raw.get("trashed") is True,
                },
            )
        if kind != "file":
            raise SourceError("not_found")
        # A Drive ID does not say where the file lives: its parents do. Only metadata is
        # read before the pack check; the text is read only for a file inside the pack.
        raw = self._metadata(ctx, native_id)
        container = self._pack_parent(ctx, raw)
        if container is None:
            raise OutsidePack(ACTOR_ID, ctx.allowlist_kind, link)
        if raw.get("mimeType") in (FOLDER, SHORTCUT):
            raise SourceError("not_found")
        return replace(self._file(ctx, raw, str(container)), native_id=native_id)

    # -- reading files -------------------------------------------------------------

    def _body(self, ctx: AdapterContext, file_id: str, mime: str) -> str:
        if mime not in _TEXT:
            return ""
        export = _TEXT[mime]
        try:
            if export is not None:
                response = self._request(
                    ctx, f"/drive/v3/files/{file_id}/export", {"mimeType": export}
                )
            else:
                response = self._request(
                    ctx, f"/drive/v3/files/{file_id}", {"alt": "media", **_DRIVES}
                )
        except EgressFailed as exc:
            if exc.reason == "too_large":
                return ""  # read by name alone; the cap holds
            raise
        except _NotDownloadable:
            # A file whose owner stopped viewers downloading it is still visible: it is
            # read by name, and the connection itself is fine. Any other refusal raises.
            return ""
        if export == "application/zip":
            return _sheet_text(response.content)
        return response.content.decode("utf-8", errors="replace")

    def _file(self, ctx: AdapterContext, raw: Mapping[str, Any], container: str) -> SourceObject:
        file_id = str(raw["id"])
        mime = _text(raw.get("mimeType"))
        title = _text(raw.get("name"))
        text = self._body(ctx, file_id, mime) if raw.get("trashed") is not True else ""
        modified = raw.get("modifiedTime")
        revision = raw.get("headRevisionId")
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="file",
            native_id=file_id,
            container=container,
            title=title,
            link=_link(file_id, mime),
            state={
                "mime_type": mime or None,
                "modified_time": modified if isinstance(modified, str) else None,
                "head_revision_id": revision if isinstance(revision, str) else None,
                "trashed": raw.get("trashed") is True,
            },
            identifiers=identifiers_in(title, text),
            links=links_in(text),
            text=text,
        )


ADAPTER = DriveAdapter()
