"""Read-only GitHub adapter (design §6, §12; decision D9).

Bosworth holds a GitHub App's ID, its installation ID and its private key. It never
holds a long-lived token: on use it signs a ten-minute JWT with the key, reads the
installation, and mints a one-hour installation token limited to

* the repositories of the tenant's enabled pack that the installation's account owns,
  and nothing else the installation can see;
* read access, whatever the app was granted. A token GitHub returns with anything but
  ``read`` is refused and never used.

Requests go through the ``EgressClient``: GETs to ``api.github.com`` only, plus the one
POST the manifest names (``credential.token_url``), to the installation's
``access_tokens`` endpoint. Every GET goes through ``_get``, which refuses any path
outside ``READ_ENDPOINTS`` (AT-D14), and owner, repository, number and SHA are checked
against GitHub's shapes before they go into a URL, so text in a pull request cannot
steer a request (AT-D11).

What it reads:

* ``check``: ``GET /app/installations/{id}`` with the JWT. 200 gives the account the
  app is installed on (the connection's account boundary) and its permissions, as
  ``name:level`` scopes. 401, 403 or 404, or a key that does not parse, is
  ``unauthorized``; a suspended installation too.
* ``search``: ``GET /search/issues`` for the text as a phrase, limited with ``repo:``
  qualifiers to the pack's repositories. Each hit is then read in full.
* ``fetch``: a pull request or issue (``owner/repo#N``) or a commit (``owner/repo@sha``,
  or a bare 40-character SHA, looked for in each pack repository in turn).

A pull request's ``checks`` is the rollup of the check runs on its head commit:
``failure`` if any finished as failure, timed out, cancelled or needing action,
``pending`` if any has not finished, ``success`` if all finished otherwise, and
``None`` with no check runs (or more than one page of them and no failure seen).
``review_requested`` is whether the installation's account is among the requested
reviewers.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from bosworth.actors.contract import (
    AdapterContext,
    CheckResult,
    SearchResult,
    SourceError,
    SourceObject,
)
from bosworth.actors.egress import EgressFailed, EgressResponse, TokenBucket
from bosworth.adapters._text import identifiers_in, links_in
from bosworth.vault import Secret

API = "https://api.github.com"
WEB = "https://github.com"
ACTOR_ID = "github"
API_VERSION = "2022-11-28"

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_NAME = r"[A-Za-z0-9._-]{1,100}"
_REPO = re.compile(rf"^({_OWNER})/({_NAME})$")
_NUMBER = re.compile(r"^[1-9][0-9]{0,8}$")
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_INSTALLATION_ID = re.compile(r"^[0-9]{1,20}$")
# GitHub accepts the app ID or, since 2024, its client ID as the JWT issuer.
_APP_ID = re.compile(r"^(?:[0-9]{1,20}|Iv[0-9A-Za-z._-]{1,40})$")
_WEB_PATH = re.compile(rf"^/({_OWNER})/({_NAME})/(pull|issues|commit)/([0-9a-f]{{1,40}})$")
_WEB_KIND = {"pull_request": "pull", "issue": "issues", "commit": "commit"}

_R = rf"/repos/{_OWNER}/{_NAME}"
# The only paths this adapter may GET, relative to API. The token endpoint is the
# manifest's ``credential.token_url``; nothing else is ever POSTed.
READ_ENDPOINTS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/app/installations/[0-9]{1,20}$"),
    re.compile(r"^/search/issues$"),
    re.compile(rf"^{_R}/pulls/[0-9]{{1,9}}$"),
    re.compile(rf"^{_R}/issues/[0-9]{{1,9}}$"),
    re.compile(rf"^{_R}/issues/[0-9]{{1,9}}/comments$"),
    re.compile(rf"^{_R}/commits/[0-9a-f]{{7,40}}$"),
    re.compile(rf"^{_R}/commits/[0-9a-f]{{40}}/check-runs$"),
)

# What a token is asked for, each at read and only if the installation has it.
READ_PERMISSIONS: tuple[str, ...] = ("metadata", "contents", "issues", "pull_requests", "checks")
_FAILED = frozenset({"failure", "timed_out", "cancelled", "action_required", "startup_failure"})

MAX_QUERY = 200
PAGE = 100  # GitHub's largest page; one page of comments and check runs is read
JWT_LIFETIME = 540  # seconds; GitHub allows at most ten minutes
REFRESH_MARGIN = 300  # mint a new token when the cached one has less than this left
MAX_CACHED = 64
# GitHub allows an installation 30 searches a minute, apart from its other REST reads, so
# searches draw on a budget of their own, shared by every request for one connection.
SEARCH_PER_MINUTE = 24
SEARCH_BURST = 6


class CredentialProblem(ValueError):
    """The stored credential is not an app ID, an installation ID and an RSA key.

    The message says which part is wrong, never what it holds.
    """


@dataclass(frozen=True, slots=True)
class AppCredential:
    app_id: str
    installation_id: str
    key: rsa.RSAPrivateKey = field(repr=False)


def parse_credential(secret: Secret) -> AppCredential:
    """Line 1 the app ID (or client ID), line 2 the installation ID, then the PEM key."""
    lines = secret.reveal().strip().splitlines()
    if len(lines) < 3:
        raise CredentialProblem(
            "expected the app ID, the installation ID and the private key, in that order"
        )
    app_id, installation_id = lines[0].strip(), lines[1].strip()
    if not _APP_ID.match(app_id):
        raise CredentialProblem("the first line must be the app ID (digits) or its client ID")
    if not _INSTALLATION_ID.match(installation_id):
        raise CredentialProblem("the second line must be the installation ID (digits)")
    pem = "\n".join(line.strip() for line in lines[2:]).strip() + "\n"
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise CredentialProblem("the rest must be the app's private key (.pem)") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialProblem("the private key must be the RSA key GitHub generated")
    return AppCredential(app_id, installation_id, key)


def split_repo(value: object) -> tuple[str, str] | None:
    """``(owner, name)`` for a well-formed ``owner/name``; never ``.`` or ``..``."""
    if not isinstance(value, str):
        return None
    match = _REPO.match(value)
    if match is None or set(match.group(2)) == {"."}:
        return None
    return match.group(1), match.group(2)


@dataclass(frozen=True, slots=True)
class _Token:
    value: Secret = field(repr=False)
    expires: float  # epoch seconds
    owner: str  # the installation's account login, lower case


_TOKENS: dict[tuple[object, ...], _Token] = {}
_LOCK = threading.Lock()
_now = time.time  # replaced in tests
_SEARCH = TokenBucket(rate=SEARCH_PER_MINUTE / 60, burst=SEARCH_BURST)


def clear_tokens() -> None:
    """Forget cached tokens and the search budget (tests, and a process that reconnects)."""
    global _SEARCH
    with _LOCK:
        _TOKENS.clear()
        _SEARCH = TokenBucket(rate=SEARCH_PER_MINUTE / 60, burst=SEARCH_BURST)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _time(value: object) -> str | None:
    """A GitHub timestamp as UTC ISO 8601 (``2026-12-13T08:00:00Z``); ``None`` if absent
    or unreadable, so a bad value never dates an artifact."""
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json(response: EgressResponse) -> Any:
    try:
        return json.loads(response.content)
    except ValueError:
        raise SourceError("unexpected") from None


def _status_error(response: EgressResponse) -> SourceError:
    status = response.status_code
    if status == 429 or (status == 403 and response.headers.get("x-ratelimit-remaining") == "0"):
        return SourceError("rate_limited")  # rate limited, not refused
    if status in (401, 403):
        return SourceError("unauthorized")
    if status in (404, 410, 422):
        return SourceError("not_found")
    return SourceError("http_error")


class GitHubAdapter:
    actor_id = ACTOR_ID
    egress_hosts = frozenset({"api.github.com"})

    # -- credential ----------------------------------------------------------------

    def validate_credential(self, secret: Secret) -> str | None:
        """What is wrong with a credential before it is stored, or ``None``."""
        try:
            parse_credential(secret)
        except CredentialProblem as exc:
            return str(exc)
        return None

    def _headers(self, bearer: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "bosworth",
        }

    def _app_jwt(self, cred: AppCredential) -> str:
        now = int(_now())
        claims = {"iat": now - 60, "exp": now + JWT_LIFETIME, "iss": cred.app_id}
        return jwt.encode(claims, cred.key, algorithm="RS256")

    def _installation(self, ctx: AdapterContext, cred: AppCredential) -> dict[str, Any]:
        path = f"/app/installations/{cred.installation_id}"
        response = ctx.http.get(f"{API}{path}", headers=self._headers(self._app_jwt(cred)))
        if response.status_code != 200:
            raise _status_error(response)
        body = _json(response)
        account = body.get("account") if isinstance(body, dict) else None
        login = account.get("login") if isinstance(account, dict) else None
        if not (isinstance(login, str) and re.fullmatch(_OWNER, login)):
            raise SourceError("unexpected")
        if body.get("suspended_at"):
            raise SourceError("unauthorized")
        return body

    def _cache_key(self, ctx: AdapterContext) -> tuple[object, ...]:
        fingerprint = hashlib.sha256(ctx.credential.reveal().encode("utf-8")).hexdigest()
        return (ctx.tenant_id, ctx.connection_id, fingerprint, ctx.allowlist)

    def _token(self, ctx: AdapterContext, *, fresh: bool = False) -> _Token | None:
        """A read-only token for the pack's repositories, or ``None`` if it has none."""
        key = self._cache_key(ctx)
        with _LOCK:
            cached = _TOKENS.get(key)
        if cached is not None and not fresh and cached.expires - _now() > REFRESH_MARGIN:
            return cached
        try:
            cred = parse_credential(ctx.credential)
        except CredentialProblem:
            raise SourceError("unauthorized") from None
        install = self._installation(ctx, cred)
        owner = install["account"]["login"].lower()
        names = sorted({n for o, n in self._repos(ctx).values() if o.lower() == owner})
        if not names:
            return None
        granted = install.get("permissions")
        granted = granted if isinstance(granted, dict) else {}
        body = {
            "repositories": names,
            "permissions": {p: "read" for p in READ_PERMISSIONS if p in granted},
        }
        response = ctx.http.exchange(
            f"{API}/app/installations/{cred.installation_id}/access_tokens",
            headers=dict(
                self._headers(self._app_jwt(cred)), **{"Content-Type": "application/json"}
            ),
            body=json.dumps(body).encode("utf-8"),
        )
        if response.status_code in (401, 403, 404, 422):
            # 422: a pack repository the installation was not given, or a permission
            # it lacks. Either way the connection cannot read what the pack needs.
            raise SourceError("unauthorized")
        if response.status_code != 201:
            raise SourceError("unexpected")
        data = _json(response)
        if not isinstance(data, dict) or not isinstance(data.get("token"), str):
            raise SourceError("unexpected")
        permissions = data.get("permissions")
        if not isinstance(permissions, dict) or any(v != "read" for v in permissions.values()):
            raise SourceError("unexpected")  # never use a token that can write
        try:
            expires = datetime.fromisoformat(str(data.get("expires_at"))).timestamp()
        except ValueError:
            expires = _now() + 3000
        token = _Token(Secret(data["token"]), expires, owner)
        with _LOCK:
            if len(_TOKENS) >= MAX_CACHED and key not in _TOKENS:
                _TOKENS.pop(next(iter(_TOKENS)))
            _TOKENS[key] = token
        return token

    def _forget(self, ctx: AdapterContext) -> None:
        with _LOCK:
            _TOKENS.pop(self._cache_key(ctx), None)

    # -- transport -----------------------------------------------------------------

    def _get(self, ctx: AdapterContext, path: str, params: Mapping[str, str] | None = None) -> Any:
        if not any(rule.match(path) for rule in READ_ENDPOINTS):
            raise SourceError("unexpected")  # a path outside the read list is a bug
        for attempt in (0, 1):
            token = self._token(ctx, fresh=attempt == 1)
            if token is None:
                raise SourceError("not_found")  # the pack has no repository it can read
            response = ctx.http.get(
                f"{API}{path}", headers=self._headers(token.value.reveal()), params=params
            )
            if response.status_code == 401 and attempt == 0:
                self._forget(ctx)  # revoked or expired early: mint once more
                continue
            if response.status_code != 200:
                if response.status_code == 401:
                    self._forget(ctx)
                raise _status_error(response)
            return _json(response)
        raise SourceError("unauthorized")  # pragma: no cover - the loop always returns

    # -- the pack ------------------------------------------------------------------

    def _repos(self, ctx: AdapterContext) -> dict[str, tuple[str, str]]:
        """The pack's repositories by lower-case name, as (owner, name) as allowed."""
        repos: dict[str, tuple[str, str]] = {}
        for value in sorted(ctx.allowlist):
            parts = split_repo(value)
            if parts is not None:
                repos[value.lower()] = parts
        return repos

    def _in_pack(self, ctx: AdapterContext, repo: str, link: str | None) -> str:
        """The pack's own spelling of ``repo``, or ``OutsidePack``."""
        for value in ctx.allowlist:
            if value.lower() == repo.lower() and split_repo(value) is not None:
                return ctx.require_in_pack(value, link=link)
        ctx.require_in_pack(repo, link=link)  # raises OutsidePack
        raise SourceError("unexpected")  # pragma: no cover

    # -- operations ----------------------------------------------------------------

    def check(self, ctx: AdapterContext) -> CheckResult:
        try:
            cred = parse_credential(ctx.credential)
        except CredentialProblem:
            return CheckResult("unauthorized")
        try:
            install = self._installation(ctx, cred)
        except SourceError as exc:
            if exc.reason in ("unauthorized", "not_found"):
                return CheckResult("unauthorized")
            return CheckResult("unreachable")
        granted = install.get("permissions")
        scopes = tuple(
            sorted(
                f"{name}:{level}"
                for name, level in (granted if isinstance(granted, dict) else {}).items()
                if isinstance(name, str) and isinstance(level, str)
            )
        )
        return CheckResult("ok", account_boundary=install["account"]["login"], scopes=scopes)

    def parse_link(self, kind: str, path: str) -> str | None:
        """The native ID in a github.com path the manifest recognises, or ``None``."""
        match = _WEB_PATH.match(path)
        if match is None or _WEB_KIND.get(kind) != match.group(3):
            return None
        repo = f"{match.group(1)}/{match.group(2)}"
        if split_repo(repo) is None:
            return None
        ref = match.group(4)
        if kind == "commit":
            return f"{repo.lower()}@{ref}" if _SHA.match(ref) else None
        return f"{repo.lower()}#{ref}" if _NUMBER.match(ref) else None

    def search(self, ctx: AdapterContext, text: str, *, limit: int = 20) -> SearchResult:
        needle = " ".join(re.sub(r'["\\]', " ", text or "").split())
        if not needle or len(needle) > MAX_QUERY:
            return SearchResult(())
        found: list[SourceObject] = []
        try:
            token = self._token(ctx)
            if token is None:
                return SearchResult(())
            repos = {
                key: f"{o}/{n}"
                for key, (o, n) in self._repos(ctx).items()
                if o.lower() == token.owner
            }
            query = f'"{needle}" ' + " ".join(f"repo:{r}" for r in repos.values())
            if not _SEARCH.take((ctx.tenant_id, ctx.connection_id)):
                raise EgressFailed("rate_limited")
            body = self._get(
                ctx, "/search/issues", {"q": query, "per_page": str(max(1, min(limit, PAGE)))}
            )
            items = body.get("items") if isinstance(body, dict) else None
            if not isinstance(items, list):
                raise SourceError("unexpected")
            partial = bool(body.get("incomplete_results")) or (
                isinstance(body.get("total_count"), int) and body["total_count"] > len(items)
            )
            for raw in items:
                try:
                    hit = self._hit(ctx, raw, repos)
                except SourceError as exc:
                    if exc.reason == "unauthorized":
                        raise  # the connection needs attention, not a partial answer
                    if exc.reason == "rate_limited":
                        # GitHub asked us to stop: reading more hits would be refused too.
                        if not found:
                            raise
                        return SearchResult(tuple(found), partial=True, stopped_by="rate_limited")
                    partial = True  # a hit that read badly: the answer is incomplete
                    continue
                if hit is not None:
                    found.append(hit)
                    if len(found) >= limit:
                        return SearchResult(tuple(found), partial=True)
        except EgressFailed as exc:
            if not found:
                raise  # nothing read: the source failed, it did not answer in part
            return SearchResult(tuple(found), partial=True, stopped_by=exc.reason)
        return SearchResult(tuple(found), partial=partial)

    def _hit(
        self, ctx: AdapterContext, raw: object, repos: Mapping[str, str]
    ) -> SourceObject | None:
        if not isinstance(raw, dict):
            return None
        url = _text(raw.get("repository_url"))
        prefix = f"{API}/repos/"
        repo = repos.get(url[len(prefix) :].lower()) if url.startswith(prefix) else None
        number = raw.get("number")
        if repo is None or not (isinstance(number, int) and 0 < number < 10**9):
            return None  # outside the pack: GitHub's answer, not ours to trust
        try:
            if "pull_request" in raw:
                return self._pull(ctx, repo, str(number))
            return self._issue(ctx, repo, raw)
        except SourceError as exc:
            if exc.reason == "not_found":
                return None  # gone since the search ran
            raise

    def fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, *, link: str | None = None
    ) -> SourceObject:
        found = self._fetch(ctx, kind, native_id, link)
        # The resolver files an object under the ID it asked for: a bare SHA, or a short
        # one from a link, stays as asked, and so does the repository's spelling.
        same = found.native_id == native_id.lower() or (
            kind == "commit"
            and (
                found.native_id.startswith(native_id.lower())  # owner/repo@short-sha
                or found.native_id.endswith(f"@{native_id}")  # a bare SHA
            )
        )
        if not same:
            raise SourceError("unexpected")
        return replace(found, native_id=native_id)

    def _fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, link: str | None
    ) -> SourceObject:
        if kind == "commit" and isinstance(native_id, str) and _FULL_SHA.match(native_id):
            return self._commit_anywhere(ctx, native_id)
        sep = "@" if kind == "commit" else "#"
        repo, _, ref = (native_id if isinstance(native_id, str) else "").partition(sep)
        if split_repo(repo) is None:
            raise SourceError("not_found")
        if kind in ("pull_request", "issue"):
            if not _NUMBER.match(ref):
                raise SourceError("not_found")
            repo = self._in_pack(ctx, repo, link)
            if kind == "pull_request":
                return self._pull(ctx, repo, ref)
            raw = self._get(ctx, f"/repos/{repo}/issues/{ref}")
            if isinstance(raw, dict) and "pull_request" in raw:
                return self._pull(ctx, repo, ref)  # an issue number that is a pull request
            return self._issue(ctx, repo, raw)
        if kind == "commit":
            if not _SHA.match(ref):
                raise SourceError("not_found")
            return self._commit(ctx, self._in_pack(ctx, repo, link), ref)
        raise SourceError("not_found")

    # -- reading objects -----------------------------------------------------------

    def _comment_identifiers(self, ctx: AdapterContext, repo: str, number: str) -> list[str]:
        """Identifiers in the first page of comments: an agent often posts its UUID there."""
        body = self._get(ctx, f"/repos/{repo}/issues/{number}/comments", {"per_page": str(PAGE)})
        if not isinstance(body, list):
            return []
        return [_text(c.get("body")) for c in body if isinstance(c, dict)]

    def _checks(self, ctx: AdapterContext, repo: str, sha: str) -> str | None:
        body = self._get(ctx, f"/repos/{repo}/commits/{sha}/check-runs", {"per_page": str(PAGE)})
        runs = body.get("check_runs") if isinstance(body, dict) else None
        if not isinstance(runs, list):
            raise SourceError("unexpected")
        runs = [r for r in runs if isinstance(r, dict)]
        if any(r.get("status") == "completed" and r.get("conclusion") in _FAILED for r in runs):
            return "failure"
        total = body.get("total_count")
        if not runs or (isinstance(total, int) and total > len(runs)):
            return None  # no checks, or more than we read: unknown, not success
        if any(r.get("status") != "completed" for r in runs):
            return "pending"
        return "success"

    def _pull(self, ctx: AdapterContext, repo: str, number: str) -> SourceObject:
        raw = self._get(ctx, f"/repos/{repo}/pulls/{number}")
        if not isinstance(raw, dict) or str(raw.get("number")) != number:
            raise SourceError("unexpected")
        head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
        base = raw.get("base") if isinstance(raw.get("base"), dict) else {}
        head_sha = head.get("sha") if isinstance(head.get("sha"), str) else None
        if head_sha is not None and not _FULL_SHA.match(head_sha):
            raise SourceError("unexpected")
        merged = bool(raw.get("merged"))
        merge_sha = raw.get("merge_commit_sha")
        token = self._token(ctx)
        owner = token.owner if token else ""
        reviewers = raw.get("requested_reviewers")
        requested = {
            r["login"].lower()
            for r in (reviewers if isinstance(reviewers, list) else [])
            if isinstance(r, dict) and isinstance(r.get("login"), str)
        }
        title, text = _text(raw.get("title")), _text(raw.get("body"))
        comments = self._comment_identifiers(ctx, repo, number)
        state: dict[str, object] = {
            "state": _text(raw.get("state")) or None,
            "merged": merged,
            "merge_commit_sha": merge_sha if merged and isinstance(merge_sha, str) else None,
            "head_sha": head_sha,
            "base": base.get("ref") if isinstance(base.get("ref"), str) else None,
            "checks": self._checks(ctx, repo, head_sha) if head_sha else None,
            "review_requested": bool(owner) and owner in requested,
            # When it was opened: fixed, so it orders the trail without making a new
            # version each time someone comments (updated_at would).
            "created_at": _time(raw.get("created_at")),
        }
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="pull_request",
            native_id=f"{repo.lower()}#{number}",
            container=repo,
            title=title,
            link=f"{WEB}/{repo}/pull/{number}",
            state=state,
            identifiers=identifiers_in(title, text, *comments),
            links=links_in(text),
            text=text,
        )

    def _issue(self, ctx: AdapterContext, repo: str, raw: object) -> SourceObject:
        if not isinstance(raw, dict) or not isinstance(raw.get("number"), int):
            raise SourceError("unexpected")
        number = str(raw["number"])
        assignees = raw.get("assignees")
        title, text = _text(raw.get("title")), _text(raw.get("body"))
        comments = self._comment_identifiers(ctx, repo, number)
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="issue",
            native_id=f"{repo.lower()}#{number}",
            container=repo,
            title=title,
            link=f"{WEB}/{repo}/issues/{number}",
            state={
                "state": _text(raw.get("state")) or None,
                "assignees": sorted(
                    a["login"]
                    for a in (assignees if isinstance(assignees, list) else [])
                    if isinstance(a, dict) and isinstance(a.get("login"), str)
                ),
                "created_at": _time(raw.get("created_at")),
            },
            identifiers=identifiers_in(title, text, *comments),
            links=links_in(text),
            text=text,
        )

    def _commit(self, ctx: AdapterContext, repo: str, ref: str) -> SourceObject:
        raw = self._get(ctx, f"/repos/{repo}/commits/{ref}")
        sha = raw.get("sha") if isinstance(raw, dict) else None
        if not (isinstance(sha, str) and _FULL_SHA.match(sha) and sha.startswith(ref)):
            raise SourceError("unexpected")
        detail = raw.get("commit") if isinstance(raw.get("commit"), dict) else {}
        message = _text(detail.get("message"))
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="commit",
            native_id=f"{repo.lower()}@{sha}",
            container=repo,
            title=message.split("\n", 1)[0],
            link=f"{WEB}/{repo}/commit/{sha}",
            state={"checks": self._checks(ctx, repo, sha)},
            identifiers=identifiers_in(message),
            text=message,
        )

    def _commit_anywhere(self, ctx: AdapterContext, sha: str) -> SourceObject:
        """A bare SHA names no repository: look in each pack repository the app can read."""
        token = self._token(ctx)
        if token is None:
            raise SourceError("not_found")
        for value in sorted(ctx.allowlist):
            parts = split_repo(value)
            if parts is None or parts[0].lower() != token.owner:
                continue
            try:
                return self._commit(ctx, value, sha)
            except SourceError as exc:
                if exc.reason != "not_found":
                    raise
        raise SourceError("not_found")


ADAPTER = GitHubAdapter()
