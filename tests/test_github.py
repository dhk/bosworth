"""GitHub adapter (PR 8): contract tests against a fake REST API, AT-D11, AT-D12, AT-D14.

The adapter holds a GitHub App key, never a long-lived token: these tests check that
what leaves the process is only reads, plus one POST to mint a token that is read-only
and limited to the pack's repositories.
"""

from __future__ import annotations

import ast
import inspect
import json
import logging
from pathlib import Path

import pytest

import bosworth.adapters.github as github
from bosworth.actors.contract import OutsidePack, SearchResult, SourceError
from bosworth.actors.egress import EgressFailed, EgressRefused, TokenBucket
from bosworth.actors.registry import load_registry
from bosworth.vault import Secret, scrub
from tests._github import (
    APP_ID,
    COMMIT,
    CREDENTIAL,
    EVIL,
    HEAD,
    IN,
    IN2,
    INSTALLATION_ID,
    MERGE,
    OTHER,
    OUT,
    OWNER,
    PEM,
    REQUEST_UUID,
    RESPONSE_UUID,
    TOKEN_URL,
    FakeGitHub,
    _run,
    context,
)

ADAPTER = github.ADAPTER
MANIFEST = load_registry().actor("github").manifest
TOKEN_ENDPOINT = f"https://api.github.com/app/installations/{INSTALLATION_ID}/access_tokens"


@pytest.fixture(autouse=True)
def _fresh_tokens():
    github.clear_tokens()
    yield
    github.clear_tokens()


def every_request_is_a_read(fake: FakeGitHub) -> None:
    """AT-D14: GETs to the read endpoints, and POSTs only to mint a token."""
    assert fake.requests, "expected at least one request"
    for request in fake.requests:
        assert request.url.host == "api.github.com"
        if request.method == "POST":
            assert str(request.url) == TOKEN_ENDPOINT
            continue
        assert request.method == "GET"
        assert any(rule.match(request.url.path) for rule in github.READ_ENDPOINTS), request.url


# --- registry and manifest ---------------------------------------------------------


def test_registry_loads_the_github_adapter_against_its_manifest():
    actor = load_registry().actor("github")
    assert actor.adapter is ADAPTER
    assert ADAPTER.egress_hosts == MANIFEST.egress_hosts


def test_the_manifest_names_only_the_installation_token_endpoint():
    assert TOKEN_URL is not None
    assert TOKEN_URL.fullmatch(TOKEN_ENDPOINT)
    for other in (
        "https://api.github.com/app/installations/1/access_tokens/x",
        "https://api.github.com/repos/o/r/pulls/1/merge",
        "https://api.github.com/app/installations/1/access_tokens?x=1",
        "http://api.github.com/app/installations/1/access_tokens",
    ):
        assert not TOKEN_URL.fullmatch(other), other


def test_the_token_asks_for_every_scope_the_manifest_declares():
    declared = {scope.split(":")[0] for scope in MANIFEST.credential.scopes}
    assert declared == set(github.READ_PERMISSIONS)
    assert all(scope.endswith(":read") for scope in MANIFEST.credential.scopes)


def test_state_fields_are_exactly_those_the_manifest_declares():
    fake = FakeGitHub()
    ctx = context(fake)
    pull = ADAPTER.fetch(ctx, "pull_request", f"{IN}#18")
    issue = ADAPTER.fetch(ctx, "issue", f"{IN}#26")
    commit = ADAPTER.fetch(ctx, "commit", f"{IN2}@{COMMIT}")
    for obj in (pull, issue, commit):
        assert set(obj.state) == set(MANIFEST.objects[obj.kind]), obj.kind
    every_request_is_a_read(fake)


def test_the_adapter_posts_only_through_exchange_and_never_writes():
    # AT-D14: the module never calls a write method, and its one POST is ``exchange``.
    tree = ast.parse(inspect.getsource(github))
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & {"post", "put", "patch", "delete", "request", "stream"}
    assert "exchange" in calls


# --- the credential ----------------------------------------------------------------


def test_a_well_formed_credential_parses():
    cred = github.parse_credential(Secret(CREDENTIAL))
    assert (cred.app_id, cred.installation_id) == (APP_ID, INSTALLATION_ID)
    assert "PRIVATE" not in repr(cred)


def test_a_client_id_is_accepted_as_the_issuer():
    cred = github.parse_credential(Secret(f"Iv23liAbCdEf\n{INSTALLATION_ID}\n{PEM}"))
    assert cred.app_id == "Iv23liAbCdEf"


@pytest.mark.parametrize(
    ("credential", "part"),
    [
        (f"{APP_ID}\n{INSTALLATION_ID}", "in that order"),
        (PEM, "first line"),
        (f"app\n{INSTALLATION_ID}\n{PEM}", "first line"),
        (f"{APP_ID}\nfoo\n{PEM}", "second line"),
        (f"{APP_ID}\n{INSTALLATION_ID}\nnot a key\nat all", "private key"),
    ],
)
def test_a_malformed_credential_says_which_part_and_never_the_value(credential, part):
    problem = ADAPTER.validate_credential(Secret(credential))
    assert problem is not None and part in problem
    assert "BEGIN" not in problem and INSTALLATION_ID not in problem


def test_a_bad_credential_checks_as_unauthorized_without_a_request():
    fake = FakeGitHub()
    result = ADAPTER.check(context(fake, credential=f"{APP_ID}\n{INSTALLATION_ID}\nnope\nno"))
    assert result.outcome == "unauthorized"
    assert fake.requests == []


# --- check -------------------------------------------------------------------------


def test_check_reads_the_installation_with_a_short_app_jwt():
    fake = FakeGitHub()
    result = ADAPTER.check(context(fake))
    assert result.outcome == "ok"
    assert result.account_boundary == OWNER
    assert result.scopes == (
        "checks:read", "contents:read", "issues:read", "metadata:read", "pull_requests:read",
    )  # fmt: skip
    assert fake.paths() == [f"/app/installations/{INSTALLATION_ID}"]
    assert fake.posts() == []  # a check mints no token


def test_check_is_unauthorized_for_a_wrong_key_or_a_suspended_installation():
    fake = FakeGitHub()
    other = github.parse_credential(Secret(CREDENTIAL))
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = wrong.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    assert other.app_id == APP_ID
    assert ADAPTER.check(
        context(fake, credential=f"{APP_ID}\n{INSTALLATION_ID}\n{pem}")
    ).outcome == ("unauthorized")
    fake.world["installation"]["suspended_at"] = "2026-12-01T00:00:00Z"
    assert ADAPTER.check(context(fake)).outcome == "unauthorized"


def test_check_is_unreachable_when_github_errors():
    fake = FakeGitHub()
    fake.timeout = True
    with pytest.raises(EgressFailed):
        ADAPTER.check(context(fake))  # run_check records this as unreachable


# --- the token ---------------------------------------------------------------------


def test_the_token_is_read_only_and_limited_to_pack_repositories_the_account_owns():
    fake = FakeGitHub()
    fake.world["installation"]["permissions"]["contents"] = "write"
    fake.world["installation"]["permissions"]["administration"] = "write"
    ctx = context(fake, allow=frozenset({IN, "TestOwner/Beta", OTHER}))
    ADAPTER.fetch(ctx, "issue", f"{IN}#26")
    [body] = fake.token_bodies
    assert body["repositories"] == ["Beta", "alpha"]  # never OUT, never another account
    assert body["permissions"] == {p: "read" for p in github.READ_PERMISSIONS}
    every_request_is_a_read(fake)


def test_a_token_granted_more_than_read_is_refused_and_never_used():
    fake = FakeGitHub()
    fake.world["token_permissions"] = {"issues": "read", "contents": "write"}
    with pytest.raises(SourceError) as excinfo:
        ADAPTER.fetch(context(fake), "issue", f"{IN}#26")
    assert excinfo.value.reason == "unexpected"
    assert [r.method for r in fake.requests] == ["GET", "POST"]  # nothing read with it


def test_the_token_is_cached_refreshed_before_expiry_and_reminted_once_on_401(monkeypatch):
    fake = FakeGitHub()
    ctx = context(fake)
    monkeypatch.setattr(github, "_now", lambda: fake.now)
    ADAPTER.fetch(ctx, "issue", f"{IN}#26")
    ADAPTER.fetch(ctx, "issue", f"{IN2}#4")
    assert len(fake.posts()) == 1
    fake.now += 3600 - github.REFRESH_MARGIN + 1  # inside the refresh margin
    ADAPTER.fetch(ctx, "issue", f"{IN}#26")
    assert len(fake.posts()) == 2
    fake.revoke_all()
    ADAPTER.fetch(ctx, "issue", f"{IN}#26")
    assert len(fake.posts()) == 3


def test_a_new_credential_or_pack_gets_a_new_token():
    fake = FakeGitHub()
    ADAPTER.fetch(context(fake), "issue", f"{IN}#26")
    ADAPTER.fetch(context(fake, allow=frozenset({IN})), "issue", f"{IN}#26")
    assert [b["repositories"] for b in fake.token_bodies] == [["alpha", "beta"], ["alpha"]]


def test_a_pack_repository_the_installation_cannot_read_is_unauthorized():
    fake = FakeGitHub()
    fake.world["installed"] = {IN}
    with pytest.raises(SourceError) as excinfo:
        ADAPTER.fetch(context(fake), "issue", f"{IN}#26")
    assert excinfo.value.reason == "unauthorized"


def test_the_token_and_key_never_reach_the_log(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeGitHub()
    ADAPTER.search(context(fake), REQUEST_UUID)
    [token] = fake.tokens
    assert token not in caplog.text and "PRIVATE KEY" not in caplog.text
    assert scrub(f"token {token}") == "token [redacted]"
    cached = next(iter(github._TOKENS.values()))
    assert token not in repr(cached)


# --- the pack (AT-D11) -------------------------------------------------------------


def test_a_repository_outside_the_pack_is_refused_before_any_request():
    fake = FakeGitHub()
    ctx = context(fake)
    for kind, native_id in (
        ("pull_request", f"{OUT}#3"),
        ("issue", f"{OUT}#5"),
        ("commit", f"{OUT}@{COMMIT}"),
    ):
        with pytest.raises(OutsidePack):
            ADAPTER.fetch(ctx, kind, native_id, link="https://github.com/x")
    assert fake.requests == []


@pytest.mark.parametrize(
    "native_id",
    [
        "testowner/..#18",
        "../alpha#18",
        "testowner/alpha#18/../../secret",
        "testowner/alpha#0",
        "testowner/alpha#1?x=1",
        f"testowner/alpha#{EVIL}",
        "testowner/alpha",
    ],
)
def test_hostile_native_ids_never_reach_a_url(native_id):
    fake = FakeGitHub()
    with pytest.raises(SourceError) as excinfo:
        ADAPTER.fetch(context(fake, allow=frozenset({IN, "testowner/.."})), "issue", native_id)
    assert excinfo.value.reason == "not_found"
    assert fake.requests == []


def test_parse_link_reads_the_manifest_paths_only():
    assert ADAPTER.parse_link("pull_request", "/TestOwner/Alpha/pull/18") == "testowner/alpha#18"
    assert ADAPTER.parse_link("issue", "/testowner/alpha/issues/26") == "testowner/alpha#26"
    assert ADAPTER.parse_link("commit", f"/testowner/alpha/commit/{COMMIT[:7]}") == (
        f"testowner/alpha@{COMMIT[:7]}"
    )
    assert ADAPTER.parse_link("issue", "/testowner/alpha/pull/18") is None
    assert ADAPTER.parse_link("pull_request", "/testowner/../pull/18") is None
    assert ADAPTER.parse_link("pull_request", "/testowner/alpha/pull/018") is None


def test_github_s_own_answer_cannot_widen_the_pack():
    # A search answer naming a repository outside the pack is dropped, never read.
    fake = FakeGitHub()
    fake.world["leak_search"] = True
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert {o.container for o in found.objects} <= {IN, IN2}
    assert not any(OUT.split("/")[1] in r.url.path for r in fake.requests)


# --- objects -----------------------------------------------------------------------


def test_a_pull_request_maps_state_checks_and_a_review_request():
    fake = FakeGitHub()
    pull = ADAPTER.fetch(context(fake), "pull_request", f"{IN}#18")
    assert pull.native_id == f"{IN}#18"
    assert pull.container == IN
    assert pull.link == f"https://github.com/{IN}/pull/18"
    assert pull.state == {
        "state": "open",
        "merged": False,
        "merge_commit_sha": None,  # GitHub sets one for open pulls; only a merge counts
        "head_sha": HEAD,
        "base": "main",
        "checks": "failure",
        "review_requested": True,  # the account, whatever its spelling
        "created_at": "2026-12-12T09:30:00Z",  # fixed, unlike updated_at
    }
    assert REQUEST_UUID in pull.identifiers
    assert pull.links == (EVIL,)  # found, never fetched
    every_request_is_a_read(fake)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-12-12T09:30:00Z", "2026-12-12T09:30:00Z"),
        ("2026-12-12T01:30:00-08:00", "2026-12-12T09:30:00Z"),
        ("2026-12-12T09:30:00", None),  # no zone: not trusted to date anything
        ("yesterday", None),
        (None, None),
        (1765531800, None),
    ],
)
def test_github_times_are_read_as_utc_or_not_at_all(raw, expected):
    from bosworth.adapters.github import _time

    assert _time(raw) == expected


def test_a_merged_pull_request_carries_its_merge_commit():
    fake = FakeGitHub()
    pull = ADAPTER.fetch(context(fake), "pull_request", f"{IN}#19")
    assert pull.state["merged"] is True and pull.state["merge_commit_sha"] == MERGE
    assert pull.state["review_requested"] is False


@pytest.mark.parametrize(
    ("runs", "total", "rollup"),
    [
        ([], None, None),
        ([_run(), _run(conclusion="neutral"), _run(conclusion="skipped")], None, "success"),
        ([_run(), _run("in_progress", None)], None, "pending"),
        ([_run(), _run(conclusion="timed_out")], None, "failure"),
        ([_run(), _run(conclusion="action_required")], None, "failure"),
        ([_run()], 150, None),  # more than one page and none failed: unknown
        ([_run(conclusion="cancelled")], 150, "failure"),
    ],
)
def test_check_runs_roll_up(runs, total, rollup):
    fake = FakeGitHub()
    fake.world["checks"][HEAD] = runs
    if total is not None:
        fake.world["check_total"] = total
    pull = ADAPTER.fetch(context(fake), "pull_request", f"{IN}#18")
    assert pull.state["checks"] == rollup


def test_an_issue_maps_state_assignees_and_identifiers_in_its_comments():
    fake = FakeGitHub()
    issue = ADAPTER.fetch(context(fake), "issue", f"{IN}#26")
    assert issue.state == {
        "state": "open",
        "assignees": ["testowner"],
        "created_at": "2026-12-11T08:00:00Z",
    }
    assert RESPONSE_UUID in issue.identifiers  # posted in a comment, not the body
    assert issue.link == f"https://github.com/{IN}/issues/26"


def test_an_issue_link_to_a_pull_request_reads_the_pull_request():
    fake = FakeGitHub()
    obj = ADAPTER.fetch(context(fake), "issue", f"{IN}#18")
    assert obj.kind == "pull_request" and obj.native_id == f"{IN}#18"


def test_a_native_id_keeps_the_spelling_the_resolver_asked_with():
    fake = FakeGitHub()
    obj = ADAPTER.fetch(context(fake), "pull_request", "TestOwner/Alpha#18")
    assert obj.native_id == "TestOwner/Alpha#18" and obj.container == IN


def test_a_commit_by_short_sha_and_by_bare_sha():
    fake = FakeGitHub()
    ctx = context(fake)
    short = ADAPTER.fetch(ctx, "commit", f"{IN2}@{COMMIT[:7]}")
    assert short.native_id == f"{IN2}@{COMMIT[:7]}"
    assert short.link == f"https://github.com/{IN2}/commit/{COMMIT}"
    assert short.state == {"checks": "success"}
    assert REQUEST_UUID in short.identifiers
    bare = ADAPTER.fetch(ctx, "commit", COMMIT)  # alpha first (not there), then beta
    assert bare.native_id == COMMIT and bare.container == IN2
    with pytest.raises(SourceError) as excinfo:
        ADAPTER.fetch(ctx, "commit", "e" * 40)
    assert excinfo.value.reason == "not_found"


# --- search ------------------------------------------------------------------------


def test_search_is_a_phrase_limited_to_the_pack_repositories():
    fake = FakeGitHub()
    found = ADAPTER.search(context(fake, allow=frozenset({IN, IN2, OTHER})), REQUEST_UUID)
    assert isinstance(found, SearchResult) and not found.partial
    assert {(o.kind, o.native_id) for o in found.objects} == {("pull_request", f"{IN}#18")}
    [search] = [r for r in fake.requests if r.url.path == "/search/issues"]
    query = search.url.params["q"]
    assert query == f'"{REQUEST_UUID}" repo:{IN} repo:{IN2}'  # never OTHER: not its account
    every_request_is_a_read(fake)


def test_search_finds_an_issue_by_a_uuid_in_its_comments():
    fake = FakeGitHub()
    found = ADAPTER.search(context(fake), RESPONSE_UUID)
    assert [o.native_id for o in found.objects] == [f"{IN}#26"]
    assert RESPONSE_UUID in found.objects[0].identifiers


def test_search_text_cannot_add_qualifiers_or_break_the_phrase():
    fake = FakeGitHub()
    ADAPTER.search(context(fake), 'x" repo:testowner/secret "y\\')
    [search] = [r for r in fake.requests if r.url.path == "/search/issues"]
    assert search.url.params["q"] == f'"x repo:testowner/secret y" repo:{IN} repo:{IN2}'


def test_search_ignores_empty_and_oversized_text():
    fake = FakeGitHub()
    assert ADAPTER.search(context(fake), '  " ').objects == ()
    assert ADAPTER.search(context(fake), "x" * 201).objects == ()
    assert fake.requests == []


def test_search_with_no_repository_to_read_reads_nothing_more():
    fake = FakeGitHub()
    assert ADAPTER.search(context(fake, allow=frozenset({OTHER})), "anything").objects == ()
    assert fake.posts() == []


def test_a_search_that_read_nothing_fails_rather_than_answering_in_part():
    fake = FakeGitHub()
    fake.timeout = True
    with pytest.raises(EgressFailed):
        ADAPTER.search(context(fake), REQUEST_UUID)


def test_a_hit_github_refuses_to_read_fails_the_search_rather_than_vanishing():
    # Copilot on PR 31: a 403 on a hit's checks must not read as a complete, empty search.
    fake = FakeGitHub()
    fake.world["refuse"] = {"/check-runs": 403}
    with pytest.raises(SourceError) as caught:
        ADAPTER.search(context(fake), REQUEST_UUID)
    assert caught.value.reason == "unauthorized"


def test_a_hit_gone_by_the_time_it_is_read_is_dropped():
    fake = FakeGitHub()
    fake.world["refuse"] = {"/pulls/18": 404}
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert found.objects == ()
    assert found.partial is False


def test_a_hit_that_reads_badly_after_others_were_found_makes_the_search_partial():
    fake = FakeGitHub()
    fake.world["issues"][(IN, 27)] = fake.world["issues"][(IN, 26)] | {
        "number": 27,
        "title": f"Also {REQUEST_UUID}",
    }
    fake.world["pulls"][(IN, 18)]["head"]["sha"] = "not a sha"
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert [o.native_id for o in found.objects] == [f"{IN}#27"]
    assert found.partial is True


def test_a_search_the_rate_limiter_cut_short_says_so():
    fake = FakeGitHub()
    fake.world["issues"][(IN, 27)] = fake.world["issues"][(IN, 26)] | {
        "number": 27,
        "title": f"Also {REQUEST_UUID}",
    }
    ctx = context(fake)
    ctx.http._bucket = TokenBucket(rate=0.0001, burst=6)  # enough to read the first hit only
    found = ADAPTER.search(ctx, REQUEST_UUID)
    assert [o.native_id for o in found.objects] == [f"{IN}#18"]
    assert found.partial is True and found.stopped_by == "rate_limited"


def _rate_limited_after(monkeypatch, good: int) -> None:
    """Make every hit after the first ``good`` ones answer as GitHub's rate limit does."""
    real, seen = github.GitHubAdapter._hit, [0]

    def hit(self, ctx, raw, repos):
        seen[0] += 1
        if seen[0] > good:
            raise SourceError("rate_limited")
        return real(self, ctx, raw, repos)

    monkeypatch.setattr(github.GitHubAdapter, "_hit", hit)


def test_a_rate_limit_while_reading_hits_stops_the_search_and_says_so(monkeypatch):
    # Copilot on PR 36: a rate limit on a hit is not "a hit that read badly".
    fake = FakeGitHub()
    fake.world["issues"][(IN, 27)] = fake.world["issues"][(IN, 26)] | {
        "number": 27,
        "title": f"Also {REQUEST_UUID}",
    }
    _rate_limited_after(monkeypatch, good=1)
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert [o.native_id for o in found.objects] == [f"{IN}#18"]
    assert found.partial is True and found.stopped_by == "rate_limited"


def test_a_rate_limit_on_the_first_hit_fails_the_search_as_rate_limited(monkeypatch):
    _rate_limited_after(monkeypatch, good=0)
    with pytest.raises(SourceError) as caught:
        ADAPTER.search(context(FakeGitHub()), REQUEST_UUID)
    assert caught.value.reason == "rate_limited"


def test_searches_share_a_budget_below_githubs_thirty_a_minute(monkeypatch):
    # Copilot on PR 31: the general egress bucket allows 5 a second; search allows 30 a minute.
    assert github.SEARCH_PER_MINUTE < 30
    clock = [1000.0]
    monkeypatch.setattr(
        github,
        "_SEARCH",
        github.TokenBucket(
            rate=github.SEARCH_PER_MINUTE / 60, burst=github.SEARCH_BURST, clock=lambda: clock[0]
        ),
    )
    fake = FakeGitHub()
    for _ in range(github.SEARCH_BURST):
        ADAPTER.search(context(fake), "nothing matches this")  # a fresh client each time
    searches = fake.paths().count("/search/issues")
    with pytest.raises(EgressFailed) as caught:
        ADAPTER.search(context(fake), "nothing matches this")
    assert caught.value.reason == "rate_limited"
    assert fake.paths().count("/search/issues") == searches  # nothing sent
    clock[0] += 60 / github.SEARCH_PER_MINUTE
    ADAPTER.search(context(fake), "nothing matches this")
    assert fake.paths().count("/search/issues") == searches + 1


# --- egress ------------------------------------------------------------------------


def test_exchange_refuses_any_url_but_the_token_endpoint():
    fake = FakeGitHub()
    ctx = context(fake)
    for url in (
        "https://api.github.com/repos/testowner/alpha/pulls/18/merge",
        f"{TOKEN_ENDPOINT}/../../../repos/x",
        "https://evil.example/app/installations/1/access_tokens",
    ):
        with pytest.raises(EgressRefused):
            ctx.http.exchange(url, body=b"{}")
    assert fake.requests == []


def test_the_manifest_rejects_a_token_url_that_is_not_an_anchored_https_pattern():
    from bosworth.actors.manifest import ManifestError, parse_manifest

    data = json.loads(json.dumps(_manifest_data()))
    for bad in ("https://api.github.com/x", "^http://api.github.com/x$", "^https://x"):
        data["credential"]["token_url"] = bad
        with pytest.raises(ManifestError, match="token_url"):
            parse_manifest(data)


def _manifest_data() -> dict:
    import yaml

    path = Path(github.__file__).parents[1] / "manifests" / "actors" / "github.yaml"
    return yaml.safe_load(path.read_text())


# --- with the resolver (AT-D12) ----------------------------------------------------


def _resolver_world(tmp_path, fake: FakeGitHub, *tasks):
    import time as _time

    import httpx

    from bosworth.adapters.todoist import TodoistAdapter
    from bosworth.store import connections as store
    from tests.test_resolver import World, world_with

    w = World(tmp_path, world_with(*tasks))
    w.registry = load_registry(
        adapters={"todoist": TodoistAdapter(), "github": github.GitHubAdapter(), "drive": w.drive}
    )
    routes = {"api.todoist.com": w.todoist.handler, "api.github.com": fake.handle}
    w.services.registry = w.registry
    w.services.transport = httpx.MockTransport(lambda request: routes[request.url.host](request))
    admin = w.admin("a")
    store.enable_pack(
        w.conn, admin, w.registry, w.registry.pack("agent-coordination"), {"github": [IN]}
    )
    store.connect_source(
        w.conn, admin, w.vault, w.registry, actor_id="github", secret=Secret(CREDENTIAL)
    )
    w.clock = _time.monotonic
    return w


def test_at_d12_github_timing_out_leaves_todoist_answering(tmp_path):
    from tests._todoist import IN as PROJECT
    from tests._todoist import _task

    fake = FakeGitHub()
    fake.timeout = True
    task = _task("6Jf8B0001aaaaaaa", PROJECT, f"For Muse | {REQUEST_UUID} | Research")
    w = _resolver_world(tmp_path, fake, task)
    started = w.clock()
    found = w.find(REQUEST_UUID)
    assert w.clock() - started < 25
    assert found["sources"]["github"] == "failed"
    assert found["sources"]["todoist"] == "ok"
    assert [c["title"] for c in found["candidates"]] == [task["content"]]


def test_a_todoist_link_to_a_pull_request_is_read_through_the_real_adapter(tmp_path):
    from tests._todoist import IN as PROJECT
    from tests._todoist import _task

    fake = FakeGitHub()
    task = _task(
        "6Jf8B0001aaaaaaa",
        PROJECT,
        f"For Muse | {REQUEST_UUID} | Research",
        f"Code: https://github.com/{IN}/pull/18",
    )
    w = _resolver_world(tmp_path, fake, task)
    work_id = w.work_for(REQUEST_UUID)
    trail = w.trail(work_id, refresh="always")
    pulls = [a for a in trail["artifacts"] if a["provider"] == "github"]
    assert [a["native_id"] for a in pulls] == [f"{IN}#18"]
    assert pulls[0]["current"]["status"] == "ok"
    assert trail["sources"]["github"] in ("ok", "partial")
    every_request_is_a_read(fake)
