"""A fake Google Drive v3 API and token endpoint for the adapter tests (PR 9).

Synthetic and sanitized: a made-up service account, folders, files and text, shaped like
Drive v3 and Google's OAuth token endpoint answer. Nothing here was recorded from a real
account; the first live check runs on lobster after deploy.

``FakeDrive`` holds the service account's public key and behaves as Google does where
the adapter's safety depends on it:

* ``POST https://oauth2.googleapis.com/token`` takes only a form with the JWT-bearer
  grant and an RS256 assertion signed by the key, issued by the service account, with
  this endpoint as its audience and a lifetime of at most an hour;
* a minted token is refused (401) once expired or revoked;
* the service account sees only what is shared with it, and a Google Doc has no
  ``headRevisionId``;
* every request is recorded, so tests can check exactly what left the process.

The service account's RSA key is generated at import; no key is stored in the repository.
"""

from __future__ import annotations

import html
import io
import json
import re
import time
import zipfile
from dataclasses import dataclass, field
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from bosworth.actors.contract import AdapterContext
from bosworth.actors.egress import EgressClient, TokenBucket
from bosworth.actors.registry import load_registry
from bosworth.vault import Secret

EMAIL = "bosworth-reader@test-project.iam.gserviceaccount.com"
KEY_ID = "0123456789abcdef0123456789abcdef01234567"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"  # noqa: S105 - a URL
SCOPE = "https://www.googleapis.com/auth/drive.readonly"
IN = "folderIN000001"  # the pack folder, shared with the service account
IN2 = "folderIN000002"
OUT = "folderOUT00001"  # shared with the service account, but not in the pack
HIDDEN = "folderHID00001"  # not shared at all
DOC = "docAAAA0000001"
SHEET = "sheetBBB000001"
TXT = "txtCCCC0000001"
PDF = "pdfDDDD0000001"
OUT_DOC = "docSSSS0000001"  # in OUT
TRASHED = "docTTTT0000001"
REQUEST_UUID = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"
RESPONSE_UUID = "0d1c2b3a-4f5e-4a6b-8c7d-9e0f1a2b3c4d"
EVIL = "https://evil.example/steal"
PR_LINK = "https://github.com/testowner/alpha/pull/18"

FOLDER = "application/vnd.google-apps.folder"
DOCUMENT = "application/vnd.google-apps.document"
SPREADSHEET = "application/vnd.google-apps.spreadsheet"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode("ascii")


def key_file(**changes: object) -> str:
    """A JSON key file shaped like the one Google Cloud downloads."""
    data: dict[str, object] = {
        "type": "service_account",
        "project_id": "test-project",
        "private_key_id": KEY_ID,
        "private_key": PEM,
        "client_email": EMAIL,
        "client_id": "100000000000000000001",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": TOKEN_ENDPOINT,
    }
    for name, value in changes.items():
        if value is None:
            data.pop(name, None)
        else:
            data[name] = value
    return json.dumps(data)


CREDENTIAL = key_file()
TOKEN_URL = load_registry().actor("drive").manifest.credential.token_url


def _file(file_id: str, name: str, mime: str, parents: list[str], text: str = "", **extra) -> dict:
    raw = {
        "id": file_id,
        "name": name,
        "mimeType": mime,
        "parents": parents,
        "modifiedTime": extra.pop("modifiedTime", "2026-12-13T10:00:00.000Z"),
        "trashed": extra.pop("trashed", False),
        "text": text,
        **extra,
    }
    if not mime.startswith("application/vnd.google-apps."):
        raw.setdefault("headRevisionId", "0B" + "r" * 20)
    return raw


def _cell(value: str) -> str:
    """A cell as Google writes it: escaped, a URL as a link."""
    if value.startswith("https://"):
        return f'<a href="{html.escape(value)}">{html.escape(value)}</a>'
    return html.escape(value)


def default_world() -> dict:
    files = [
        _file(IN, "Agent Coordination", FOLDER, ["root0000000001"]),
        _file(IN2, "Second folder", FOLDER, ["root0000000001"]),
        _file(OUT, "Not in the pack", FOLDER, ["root0000000001"]),
        _file(HIDDEN, "Never shared", FOLDER, ["root0000000001"]),
        _file(
            DOC,
            "Handoff notes",
            DOCUMENT,
            [IN],
            f"Request {REQUEST_UUID}\nCode: {PR_LINK}\nAlso see {EVIL}",
        ),
        _file(SHEET, "Tracker", SPREADSHEET, [IN], f"id,response\n1,{RESPONSE_UUID}\n"),
        _file(TXT, "notes.txt", "text/plain", [IN2], "plain notes, nothing to find"),
        _file(PDF, f"Evidence {REQUEST_UUID}.pdf", "application/pdf", [IN], "%PDF-1.7 binary"),
        _file(OUT_DOC, "Secret plan", DOCUMENT, [OUT], f"Hidden {REQUEST_UUID}"),
        _file(TRASHED, "Old notes", DOCUMENT, [IN], f"Old {REQUEST_UUID}", trashed=True),
    ]
    return {
        "files": {f["id"]: f for f in files},
        "shared": {IN, IN2, OUT},  # folders shared with the service account
        "token_scope": SCOPE,
        "token_lifetime": 3599,
        "token_error": None,  # e.g. (400, "invalid_grant")
        "no_download": set(),  # files whose owner stopped viewers downloading
        "refuse": {},  # path suffix -> status
    }


@dataclass
class _Issued:
    expires: float
    revoked: bool = False


@dataclass
class FakeDrive:
    world: dict = field(default_factory=default_world)
    requests: list[httpx.Request] = field(default_factory=list)
    assertions: list[dict] = field(default_factory=list)
    tokens: dict[str, _Issued] = field(default_factory=dict)
    timeout: bool = False
    now: float = field(default_factory=time.time)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def posts(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST"]

    def gets(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "GET"]

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def revoke_all(self) -> None:
        for issued in self.tokens.values():
            issued.revoked = True

    # -- what the service account can see -----------------------------------------

    def _visible(self, file_id: str) -> dict | None:
        raw = self.world["files"].get(file_id)
        if raw is None:
            return None
        if file_id in self.world["shared"]:
            return raw
        if any(p in self.world["shared"] for p in raw["parents"]):
            return raw
        return None

    @staticmethod
    def _meta(raw: dict) -> dict:
        return {k: v for k, v in raw.items() if k != "text"}

    # -- routing ------------------------------------------------------------------

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.timeout:
            raise httpx.ReadTimeout("timed out", request=request)
        if request.url.host == "oauth2.googleapis.com":
            return self._mint(request)
        if request.method != "GET" or request.url.host != "www.googleapis.com":
            return httpx.Response(404, json={"error": {"code": 404}})
        auth = request.headers.get("authorization", "").removeprefix("Bearer ")
        issued = self.tokens.get(auth)
        if issued is None or issued.revoked or issued.expires <= self.now:
            return httpx.Response(401, json={"error": {"code": 401, "status": "UNAUTHENTICATED"}})
        path = request.url.path
        for suffix, status in self.world["refuse"].items():
            if path.endswith(suffix):
                return httpx.Response(status, json={"error": {"code": status}})
        params = parse_qs(request.url.query.decode())
        parts = path.strip("/").split("/")
        if parts == ["drive", "v3", "files"]:
            return self._list(params)
        if parts[:3] != ["drive", "v3", "files"] or len(parts) not in (4, 5):
            return httpx.Response(404, json={"error": {"code": 404}})
        raw = self._visible(parts[3])
        if raw is None:
            return httpx.Response(404, json={"error": {"code": 404, "message": "File not found"}})
        if len(parts) == 5:
            if parts[4] != "export" or not raw["mimeType"].startswith(
                "application/vnd.google-apps."
            ):
                return httpx.Response(403, json={"error": {"code": 403}})
            return self._content(raw, params.get("mimeType", [""])[0])
        if params.get("alt") == ["media"]:
            if raw["mimeType"].startswith("application/vnd.google-apps."):
                return httpx.Response(403, json={"error": {"code": 403}})
            return self._content(raw)
        return httpx.Response(200, json=self._meta(raw))

    def _content(self, raw: dict, export: str = "") -> httpx.Response:
        if raw["id"] in self.world["no_download"]:
            return httpx.Response(
                403, json={"error": {"code": 403, "errors": [{"reason": "cannotDownloadFile"}]}}
            )
        if raw["mimeType"] == SPREADSHEET:
            # A sheet's tabs are split by a form feed. Google's CSV export holds the first
            # tab only; its zip export holds one HTML page per tab.
            tabs = raw["text"].split("\f")
            if export == "text/csv":
                return httpx.Response(200, content=tabs[0].encode("utf-8"))
            if export != "application/zip":
                return httpx.Response(400, json={"error": {"code": 400}})
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
                for n, tab in enumerate(tabs, start=1):
                    cells = "".join(
                        "<tr>" + "".join(f"<td>{_cell(c)}</td>" for c in row.split(",")) + "</tr>"
                        for row in tab.splitlines()
                    )
                    head = "<head><style>td { color: red }</style></head>"
                    page = f"<html>{head}<body><table>{cells}</table></body></html>"
                    archive.writestr(f"Sheet{n}.html", page)
                archive.writestr("resources/sheet.css", "td { color: red }")
            return httpx.Response(200, content=out.getvalue())
        return httpx.Response(200, content=raw["text"].encode("utf-8"))

    def _list(self, params: dict) -> httpx.Response:
        query = params["q"][0]
        match = re.match(
            r"^fullText contains '\"([^'\"\\]*)\"' and trashed = false and \((.*)\)$", query
        )
        if match is None:
            return httpx.Response(400, json={"error": {"code": 400, "message": "Invalid Value"}})
        phrase = match.group(1).lower()
        parents = set(re.findall(r"'([A-Za-z0-9_-]+)' in parents", match.group(2)))
        hits = []
        for raw in self.world["files"].values():
            if self._visible(raw["id"]) is None or raw["mimeType"] == FOLDER:
                continue
            if not (parents & set(raw["parents"]) or self.world.get("leak_search")):
                continue
            if raw["trashed"] and not self.world.get("leak_search"):
                continue
            if phrase in f"{raw['name']}\n{raw['text']}".lower():
                hits.append(self._meta(raw))
        size = int(params.get("pageSize", ["100"])[0])
        body: dict = {"files": hits[:size]}
        if len(hits) > size:
            body["nextPageToken"] = "page2"
        fields = params.get("fields", [""])[0]
        if self.world.get("incomplete_search") and "incompleteSearch" in fields:
            body["incompleteSearch"] = True  # Google returns only the fields asked for
        return httpx.Response(200, json=body)

    def _mint(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url.path != "/token":
            return httpx.Response(404, json={"error": "not_found"})
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            return httpx.Response(400, json={"error": "invalid_request"})
        form = parse_qs(request.content.decode("ascii"))
        if form.get("grant_type") != ["urn:ietf:params:oauth:grant-type:jwt-bearer"]:
            return httpx.Response(400, json={"error": "unsupported_grant_type"})
        if self.world["token_error"] is not None:
            status, error = self.world["token_error"]
            return httpx.Response(status, json={"error": error, "error_description": "no"})
        try:
            assertion = form["assertion"][0]
            header = jwt.get_unverified_header(assertion)
            claims = jwt.decode(
                assertion, KEY.public_key(), algorithms=["RS256"], audience=TOKEN_ENDPOINT,
                options={"verify_exp": False, "verify_iat": False},
            )  # fmt: skip
        except (KeyError, jwt.PyJWTError):
            return httpx.Response(400, json={"error": "invalid_grant"})
        self.assertions.append({"header": header, "claims": claims})
        if claims.get("iss") != EMAIL or not 0 < claims["exp"] - claims["iat"] <= 3600:
            return httpx.Response(400, json={"error": "invalid_grant"})
        if claims.get("scope") != SCOPE:
            return httpx.Response(400, json={"error": "invalid_scope"})
        token = f"ya29.fake{len(self.tokens):04d}{'x' * 32}"
        self.tokens[token] = _Issued(self.now + self.world["token_lifetime"])
        body = {
            "access_token": token,
            "expires_in": self.world["token_lifetime"],
            "token_type": "Bearer",
        }
        if self.world["token_scope"] is not None:
            body["scope"] = self.world["token_scope"]
        return httpx.Response(200, json=body)


def context(
    fake: FakeDrive,
    allow: frozenset[str] = frozenset({IN, IN2}),
    *,
    credential: str = CREDENTIAL,
    connection_id: str = "cn_test",
    deadline: float | None = None,
) -> AdapterContext:
    http = EgressClient(
        tenant_id="tn_test",
        actor_id="drive",
        hosts=frozenset({"www.googleapis.com", "oauth2.googleapis.com"}),
        bucket=TokenBucket(rate=1000, burst=1000),
        token_url=TOKEN_URL,
        deadline=deadline if deadline is not None else time.monotonic() + 25,
        transport=fake.transport,
        sleep=lambda _s: None,
    )
    return AdapterContext(
        tenant_id="tn_test",
        connection_id=connection_id,
        actor_id="drive",
        allowlist_kind="folders",
        allowlist=allow,
        credential=Secret(credential),
        http=http,
    )
