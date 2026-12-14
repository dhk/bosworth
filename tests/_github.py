"""A fake GitHub REST API for the adapter tests (PR 8).

Synthetic and sanitized: a made-up account, repositories, numbers and text, shaped like
the REST API (version 2022-11-28) answers. Nothing here was recorded from a real
account; the first live check runs on lobster after deploy.

``FakeGitHub`` holds a GitHub App's public key and behaves as GitHub does where the
adapter's safety depends on it:

* ``GET /app/installations/{id}`` and the token POST take only a valid RS256 JWT whose
  issuer is the app and whose lifetime is at most ten minutes;
* a minted token reads only the repositories it was minted for, and is refused (401)
  once expired or revoked;
* every request is recorded, so tests can check exactly what left the process.

The app's RSA key is generated at import; no key is stored in the repository.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from bosworth.actors.contract import AdapterContext
from bosworth.actors.egress import EgressClient, TokenBucket
from bosworth.actors.registry import load_registry
from bosworth.vault import Secret

APP_ID = "1234567"
INSTALLATION_ID = "76543210"
OWNER = "TestOwner"  # as GitHub spells the account; packs may spell it otherwise
IN = "testowner/alpha"
IN2 = "testowner/beta"
OUT = "testowner/secret"  # a repository the installation sees but the pack does not
OTHER = "otherowner/gamma"  # another account: the installation cannot see it
REQUEST_UUID = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"
RESPONSE_UUID = "0d1c2b3a-4f5e-4a6b-8c7d-9e0f1a2b3c4d"
HEAD = "a" * 40
MERGE = "b" * 40
COMMIT = "c" * 40
EVIL = "https://evil.example/steal"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
).decode("ascii")
CREDENTIAL = f"{APP_ID}\n{INSTALLATION_ID}\n{PEM}"
TOKEN_URL = load_registry().actor("github").manifest.credential.token_url


def _user(login: str) -> dict:
    return {"login": login, "id": 1, "type": "User"}


def _pull(repo: str, number: int, title: str, body: str = "", **extra) -> dict:
    return {
        "number": number,
        "title": title,
        "body": body,
        "state": extra.pop("state", "open"),
        "merged": extra.pop("merged", False),
        "merge_commit_sha": extra.pop("merge_commit_sha", MERGE),
        "head": {"sha": extra.pop("head_sha", HEAD), "ref": "feature"},
        "base": {"ref": extra.pop("base", "main"), "sha": "d" * 40},
        "requested_reviewers": [_user(u) for u in extra.pop("reviewers", [])],
        "html_url": f"https://github.com/{repo}/pull/{number}",
        "created_at": extra.pop("created_at", "2026-12-12T09:30:00Z"),
        "updated_at": extra.pop("updated_at", "2026-12-13T10:00:00Z"),
        **extra,
    }


def _issue(repo: str, number: int, title: str, body: str = "", **extra) -> dict:
    owner, name = repo.split("/")
    raw = {
        "number": number,
        "title": title,
        "body": body,
        "state": extra.pop("state", "open"),
        "assignees": [_user(u) for u in extra.pop("assignees", [])],
        "repository_url": f"https://api.github.com/repos/{owner}/{name}",
        "html_url": f"https://github.com/{repo}/issues/{number}",
        "created_at": extra.pop("created_at", "2026-12-11T08:00:00Z"),
        **extra,
    }
    return raw


def _run(status: str = "completed", conclusion: str | None = "success") -> dict:
    return {"name": "ci", "status": status, "conclusion": conclusion}


def default_world() -> dict:
    return {
        "installation": {
            "account": _user(OWNER),
            "permissions": {
                "checks": "read",
                "contents": "read",
                "issues": "read",
                "metadata": "read",
                "pull_requests": "read",
            },
            "suspended_at": None,
        },
        "installed": {IN, IN2, OUT},  # what the installation can read
        "pulls": {
            (IN, 18): _pull(
                IN,
                18,
                "PR 7: resolver",
                f"Implements {REQUEST_UUID}. See {EVIL}",
                reviewers=["testowner"],
            ),
            (IN, 19): _pull(IN, 19, "Merged one", state="closed", merged=True),
            (OUT, 3): _pull(OUT, 3, f"Private {REQUEST_UUID}"),
        },
        "issues": {
            (IN, 26): _issue(IN, 26, "Credentials: GitHub App", "Steps", assignees=["testowner"]),
            (IN2, 4): _issue(IN2, 4, "Beta issue", "Nothing here"),
            (OUT, 5): _issue(OUT, 5, f"Secret {REQUEST_UUID}", "hidden"),
        },
        "comments": {
            (IN, 26): [{"body": f"Picked up: {RESPONSE_UUID}"}],
            (IN, 18): [{"body": "LGTM"}],
        },
        "commits": {
            (IN2, COMMIT): {"sha": COMMIT, "commit": {"message": f"Fix it\n\n{REQUEST_UUID}"}},
        },
        "checks": {HEAD: [_run(), _run(conclusion="failure")], COMMIT: [_run()]},
        # The token GitHub hands back: its permissions echo the request unless set here.
        "token_permissions": None,
        "token_lifetime": 3600,
    }


@dataclass
class _Issued:
    repos: frozenset[str]
    expires: float
    revoked: bool = False


@dataclass
class FakeGitHub:
    world: dict = field(default_factory=default_world)
    requests: list[httpx.Request] = field(default_factory=list)
    token_bodies: list[dict] = field(default_factory=list)
    tokens: dict[str, _Issued] = field(default_factory=dict)
    timeout: bool = False
    now: float = field(default_factory=time.time)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def posts(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST"]

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    def revoke_all(self) -> None:
        for issued in self.tokens.values():
            issued.revoked = True

    # -- auth ---------------------------------------------------------------------

    def _jwt_ok(self, request: httpx.Request) -> bool:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return False
        try:
            claims = jwt.decode(
                auth[7:], KEY.public_key(), algorithms=["RS256"],
                options={"verify_exp": False, "verify_iat": False},
            )  # fmt: skip
        except jwt.PyJWTError:
            return False
        return claims.get("iss") == APP_ID and 0 < claims["exp"] - claims["iat"] <= 600

    def _token_repos(self, request: httpx.Request) -> frozenset[str] | None:
        auth = request.headers.get("authorization", "")
        issued = self.tokens.get(auth.removeprefix("Bearer "))
        if issued is None or issued.revoked or issued.expires <= self.now:
            return None
        return issued.repos

    # -- routing ------------------------------------------------------------------

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.timeout:
            raise httpx.ReadTimeout("timed out", request=request)
        path = request.url.path
        parts = path.strip("/").split("/")
        if parts[:2] == ["app", "installations"]:
            if parts[2] != INSTALLATION_ID:
                return httpx.Response(404, json={"message": "Not Found"})
            if not self._jwt_ok(request):
                return httpx.Response(
                    401, json={"message": "A JSON web token could not be decoded"}
                )
            if len(parts) == 3 and request.method == "GET":
                return httpx.Response(200, json=self.world["installation"])
            if len(parts) == 4 and parts[3] == "access_tokens" and request.method == "POST":
                return self._mint(request)
            return httpx.Response(404, json={"message": "Not Found"})
        if request.method != "GET":
            return httpx.Response(404, json={"message": "Not Found"})
        repos = self._token_repos(request)
        if repos is None:
            return httpx.Response(401, json={"message": "Bad credentials"})
        for suffix, status in self.world.get("refuse", {}).items():
            if path.endswith(suffix):  # e.g. a permission the installation lost
                return httpx.Response(status, json={"message": "Refused"})
        if parts == ["search", "issues"]:
            return self._search(request, repos)
        if len(parts) < 5 or parts[0] != "repos":
            return httpx.Response(404, json={"message": "Not Found"})
        repo = f"{parts[1]}/{parts[2]}".lower()
        if repo not in repos:
            return httpx.Response(404, json={"message": "Not Found"})
        kind, ref, rest = parts[3], parts[4], parts[5:]
        if kind == "pulls" and not rest:
            pull = self.world["pulls"].get((repo, int(ref)))
            return httpx.Response(200, json=pull) if pull else httpx.Response(404, json={})
        if kind == "issues" and not rest:
            issue = self.world["issues"].get((repo, int(ref)))
            if issue is None and (repo, int(ref)) in self.world["pulls"]:
                pull = self.world["pulls"][(repo, int(ref))]
                issue = dict(_issue(repo, int(ref), pull["title"]), pull_request={"url": "x"})
            return httpx.Response(200, json=issue) if issue else httpx.Response(404, json={})
        if kind == "issues" and rest == ["comments"]:
            return httpx.Response(200, json=self.world["comments"].get((repo, int(ref)), []))
        if kind == "commits" and rest == ["check-runs"]:
            runs = self.world["checks"].get(ref, [])
            total = self.world.get("check_total", len(runs))
            return httpx.Response(200, json={"total_count": total, "check_runs": runs})
        if kind == "commits" and not rest:
            match = [
                c
                for (r, sha), c in self.world["commits"].items()
                if r == repo and sha.startswith(ref)
            ]
            if not match:
                return httpx.Response(422, json={"message": "No commit found"})
            return httpx.Response(200, json=match[0])
        return httpx.Response(404, json={})

    def _mint(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        self.token_bodies.append(body)
        owner = self.world["installation"]["account"]["login"].lower()
        wanted = {f"{owner}/{n}".lower() for n in body.get("repositories", [])}
        if not wanted <= self.world["installed"]:
            return httpx.Response(422, json={"message": "There is at least one repository"})
        granted = self.world["installation"]["permissions"]
        asked = body.get("permissions") or dict(granted)
        if any(p not in granted for p in asked):
            return httpx.Response(422, json={"message": "permission not granted"})
        token = f"ghs_fake{len(self.tokens):04d}{'x' * 32}"
        self.tokens[token] = _Issued(frozenset(wanted), self.now + self.world["token_lifetime"])
        expires = datetime.fromtimestamp(self.now + self.world["token_lifetime"], UTC)
        permissions = self.world["token_permissions"] or asked
        return httpx.Response(
            201,
            json={
                "token": token,
                "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "permissions": permissions,
                "repository_selection": "selected",
            },
        )

    def _search(self, request: httpx.Request, repos: frozenset[str]) -> httpx.Response:
        query = parse_qs(request.url.query.decode())["q"][0]
        phrase = query.split('"')[1].lower()
        qualifiers = query.rsplit('"', 1)[1]  # what follows the quoted phrase
        named = {
            t.removeprefix("repo:").lower() for t in qualifiers.split() if t.startswith("repo:")
        }
        if not named <= repos:
            return httpx.Response(422, json={"message": "cannot be searched"})
        items = []
        for (repo, number), pull in self.world["pulls"].items():
            if repo in named or self.world.get("leak_search"):
                text = f"{pull['title']}\n{pull['body']}".lower()
                if phrase in text:
                    items.append(
                        dict(
                            _issue(repo, number, pull["title"], pull["body"]),
                            pull_request={"url": "x"},
                        )
                    )
        for (repo, number), issue in self.world["issues"].items():
            comments = " ".join(c["body"] for c in self.world["comments"].get((repo, number), []))
            text = f"{issue['title']}\n{issue['body']}\n{comments}".lower()
            if (repo in named or self.world.get("leak_search")) and phrase in text:
                items.append(issue)
        return httpx.Response(
            200, json={"total_count": len(items), "incomplete_results": False, "items": items}
        )


def context(
    fake: FakeGitHub,
    allow: frozenset[str] = frozenset({IN, IN2}),
    *,
    credential: str = CREDENTIAL,
    connection_id: str = "cn_test",
    deadline: float | None = None,
) -> AdapterContext:
    http = EgressClient(
        tenant_id="tn_test",
        actor_id="github",
        hosts=frozenset({"api.github.com"}),
        bucket=TokenBucket(rate=1000, burst=1000),
        token_url=TOKEN_URL,
        deadline=deadline if deadline is not None else time.monotonic() + 25,
        transport=fake.transport,
        sleep=lambda _s: None,
    )
    return AdapterContext(
        tenant_id="tn_test",
        connection_id=connection_id,
        actor_id="github",
        allowlist_kind="repositories",
        allowlist=allow,
        credential=Secret(credential),
        http=http,
    )
