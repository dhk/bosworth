"""Drive adapter (PR 9): contract tests against a fake Drive v3 API, AT-D11, AT-D12, AT-D14.

The adapter holds a service account's JSON key, never a long-lived token: these tests
check that what leaves the process is only reads, plus one POST to Google's token
endpoint for a token that can only read, and that the pack folders bound what it reads.
"""

from __future__ import annotations

import ast
import inspect
import json
import logging
from urllib.parse import parse_qs

import pytest

import bosworth.adapters.drive as drive
from bosworth.actors.contract import OutsidePack, SourceError
from bosworth.actors.egress import EgressFailed, EgressRefused
from bosworth.actors.registry import load_registry
from bosworth.vault import Secret, scrub
from tests._drive import (
    DOC,
    EMAIL,
    EVIL,
    HIDDEN,
    IN,
    IN2,
    KEY_ID,
    OUT,
    OUT_DOC,
    PDF,
    PEM,
    PR_LINK,
    REQUEST_UUID,
    RESPONSE_UUID,
    SCOPE,
    SHEET,
    TOKEN_ENDPOINT,
    TOKEN_URL,
    TRASHED,
    TXT,
    FakeDrive,
    context,
    key_file,
)

ADAPTER = drive.ADAPTER
MANIFEST = load_registry().actor("drive").manifest


@pytest.fixture(autouse=True)
def _fresh_tokens():
    drive.clear_tokens()
    yield
    drive.clear_tokens()


def every_request_is_a_read(fake: FakeDrive) -> None:
    """AT-D14: GETs to the read endpoints, and POSTs only to Google's token endpoint."""
    assert fake.requests, "expected at least one request"
    for request in fake.requests:
        if request.method == "POST":
            assert str(request.url) == TOKEN_ENDPOINT
            continue
        assert request.method == "GET"
        assert request.url.host == "www.googleapis.com"
        assert any(rule.match(request.url.path) for rule in drive.READ_ENDPOINTS), request.url


def _query(request) -> dict:
    return parse_qs(request.url.query.decode())


# --- registry and manifest ---------------------------------------------------------


def test_registry_loads_the_drive_adapter_against_its_manifest():
    actor = load_registry().actor("drive")
    assert actor.adapter is ADAPTER
    assert ADAPTER.egress_hosts == MANIFEST.egress_hosts


def test_the_manifest_names_only_googles_token_endpoint():
    assert TOKEN_URL is not None and TOKEN_URL.fullmatch(TOKEN_ENDPOINT)
    for other in (
        "https://oauth2.googleapis.com/token/x",
        "https://oauth2.googleapis.com/revoke",
        "https://oauth2.googleapis.com/token?x=1",
        "http://oauth2.googleapis.com/token",
        "https://www.googleapis.com/oauth2/v4/token",
    ):
        assert not TOKEN_URL.fullmatch(other), other


def test_the_token_asks_for_the_one_read_only_scope_the_manifest_declares():
    assert tuple(MANIFEST.credential.scopes) == (drive.SCOPE,)
    assert drive.SCOPE.endswith("/drive.readonly")


def test_state_fields_are_exactly_those_the_manifest_declares():
    fake = FakeDrive()
    ctx = context(fake)
    for obj in (ADAPTER.fetch(ctx, "file", DOC), ADAPTER.fetch(ctx, "folder", IN)):
        assert set(obj.state) == set(MANIFEST.objects[obj.kind]), obj.kind
    every_request_is_a_read(fake)


def test_the_adapter_posts_only_through_exchange_and_never_writes():
    tree = ast.parse(inspect.getsource(drive))
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & {"post", "put", "patch", "delete", "request", "stream"}
    assert "exchange" in calls


# --- the credential ----------------------------------------------------------------


def test_a_downloaded_key_file_parses():
    account = drive.parse_credential(Secret(key_file()))
    assert (account.client_email, account.key_id) == (EMAIL, KEY_ID)
    assert "PRIVATE" not in repr(account)
    assert ADAPTER.validate_credential(Secret(key_file())) is None


def _ec_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


@pytest.mark.parametrize(
    ("credential", "part"),
    [
        (PEM, "JSON key file"),
        ("[]", '"type"'),
        (key_file(type="authorized_user"), '"type"'),
        (key_file(client_email="someone@gmail.com"), '"client_email"'),
        (key_file(client_email=None), '"client_email"'),
        (key_file(private_key_id=None), '"private_key_id"'),
        (key_file(private_key_id="not hex!"), '"private_key_id"'),
        (key_file(private_key=None), '"private_key"'),
        (key_file(private_key="-----BEGIN PRIVATE KEY-----\nnope\n"), '"private_key"'),
        (key_file(private_key=_ec_pem()), "RSA"),
    ],
)
def test_a_malformed_credential_says_which_part_and_never_the_value(credential, part):
    problem = ADAPTER.validate_credential(Secret(credential))
    assert problem is not None and part in problem
    assert "BEGIN" not in problem and KEY_ID not in problem and "gmail" not in problem


def test_a_bad_credential_checks_as_unauthorized_without_a_request():
    fake = FakeDrive()
    result = ADAPTER.check(context(fake, credential=key_file(private_key="nope")))
    assert result.outcome == "unauthorized"
    assert fake.requests == []


def test_the_token_uri_in_the_key_file_is_never_used():
    fake = FakeDrive()
    ADAPTER.check(context(fake, credential=key_file(token_uri=EVIL)))
    assert [str(r.url) for r in fake.posts()] == [TOKEN_ENDPOINT]


# --- check -------------------------------------------------------------------------


def test_check_mints_a_read_only_token_with_a_short_signed_assertion():
    fake = FakeDrive()
    result = ADAPTER.check(context(fake))
    assert result.outcome == "ok"
    assert result.account_boundary == EMAIL
    assert result.scopes == (SCOPE,)
    [post] = fake.posts()
    form = parse_qs(post.content.decode("ascii"))
    assert set(form) == {"grant_type", "assertion"}
    [minted] = fake.assertions
    claims = minted["claims"]
    assert minted["header"] == {"alg": "RS256", "typ": "JWT", "kid": KEY_ID}
    assert (claims["iss"], claims["aud"], claims["scope"]) == (EMAIL, TOKEN_ENDPOINT, SCOPE)
    assert 0 < claims["exp"] - claims["iat"] <= 3600
    assert sorted(r.url.path.rsplit("/", 1)[1] for r in fake.gets()) == sorted([IN, IN2])
    every_request_is_a_read(fake)


@pytest.mark.parametrize(
    "error", [(400, "invalid_grant"), (401, "invalid_client"), (400, "invalid_scope")]
)
def test_check_is_unauthorized_when_google_refuses_the_key(error):
    fake = FakeDrive()
    fake.world["token_error"] = error
    assert ADAPTER.check(context(fake)).outcome == "unauthorized"
    assert fake.gets() == []


def test_check_is_unauthorized_when_a_pack_folder_is_not_shared_or_not_a_folder():
    fake = FakeDrive()
    assert ADAPTER.check(context(fake, allow=frozenset({IN, HIDDEN}))).outcome == "unauthorized"
    drive.clear_tokens()
    assert ADAPTER.check(context(fake, allow=frozenset({DOC}))).outcome == "unauthorized"


def test_check_is_unreachable_when_google_errors():
    fake = FakeDrive()
    fake.world["refuse"] = {f"/{IN}": 500}
    assert ADAPTER.check(context(fake)).outcome == "unreachable"
    drive.clear_tokens()
    fake.timeout = True
    with pytest.raises(EgressFailed):
        ADAPTER.check(context(fake))  # run_check records this as unreachable


def test_a_token_granted_more_than_read_is_refused_and_never_used():
    fake = FakeDrive()
    fake.world["token_scope"] = f"{SCOPE} https://www.googleapis.com/auth/drive"
    with pytest.raises(SourceError) as caught:
        ADAPTER.fetch(context(fake), "file", DOC)
    assert caught.value.reason == "unexpected"
    assert fake.gets() == []


def test_the_token_is_cached_refreshed_before_expiry_and_reminted_once_on_401(monkeypatch):
    fake = FakeDrive()
    ctx = context(fake)
    monkeypatch.setattr(drive, "_now", lambda: fake.now)
    ADAPTER.fetch(ctx, "folder", IN)
    ADAPTER.fetch(ctx, "folder", IN2)
    assert len(fake.posts()) == 1
    fake.now += 3599 - drive.REFRESH_MARGIN + 1  # inside the refresh margin
    ADAPTER.fetch(ctx, "folder", IN)
    assert len(fake.posts()) == 2
    fake.revoke_all()
    ADAPTER.fetch(ctx, "folder", IN)
    assert len(fake.posts()) == 3


def test_a_new_key_gets_a_new_token():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = other.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    fake = FakeDrive()
    ADAPTER.fetch(context(fake), "folder", IN)
    with pytest.raises(SourceError) as caught:  # the fake knows only the first key
        ADAPTER.fetch(context(fake, credential=key_file(private_key=pem)), "folder", IN)
    assert caught.value.reason == "unauthorized"
    assert len(fake.posts()) == 2


def test_the_token_and_key_never_reach_the_log(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeDrive()
    ADAPTER.search(context(fake), REQUEST_UUID)
    [token] = fake.tokens
    assert token not in caplog.text and "PRIVATE KEY" not in caplog.text
    assert scrub(f"token {token}") == "token [redacted]"
    cached = next(iter(drive._TOKENS.values()))
    assert token not in repr(cached)


# --- the pack (AT-D11) -------------------------------------------------------------


def test_a_folder_outside_the_pack_is_refused_before_any_request():
    fake = FakeDrive()
    for folder in (OUT, HIDDEN):
        with pytest.raises(OutsidePack):
            ADAPTER.fetch(context(fake), "folder", folder, link="https://drive.google.com/x")
    assert fake.requests == []


def test_a_file_outside_the_pack_is_refused_and_its_text_never_read():
    fake = FakeDrive()
    with pytest.raises(OutsidePack) as caught:
        ADAPTER.fetch(context(fake), "file", OUT_DOC, link="https://docs.google.com/x")
    assert caught.value.link == "https://docs.google.com/x"
    assert not any(p.endswith("/export") for p in fake.paths())
    assert all("alt" not in _query(r) for r in fake.gets())


def test_a_file_the_service_account_cannot_see_is_not_found():
    fake = FakeDrive()
    fake.world["files"]["docHIDE0000001"] = dict(
        fake.world["files"][DOC], id="docHIDE0000001", parents=[HIDDEN]
    )
    with pytest.raises(SourceError) as caught:
        ADAPTER.fetch(context(fake), "file", "docHIDE0000001")
    assert caught.value.reason == "not_found"


@pytest.mark.parametrize(
    "native_id",
    ["short", "../../files", f"{DOC}/export", f"{DOC}?alt=media", f"{DOC}%2F..", "a" * 101, EVIL],
)
def test_hostile_native_ids_never_reach_a_url(native_id):
    fake = FakeDrive()
    for kind in ("file", "folder"):
        with pytest.raises(SourceError) as caught:
            ADAPTER.fetch(context(fake, allow=frozenset({IN, native_id})), kind, native_id)
        assert caught.value.reason == "not_found"
    assert fake.requests == []


def test_parse_link_reads_the_manifest_paths_only():
    assert ADAPTER.parse_link("file", f"/document/d/{DOC}/edit") == DOC
    assert ADAPTER.parse_link("file", f"/document/d/{DOC}") == DOC
    assert ADAPTER.parse_link("file", f"/spreadsheets/d/{SHEET}/edit") == SHEET
    assert ADAPTER.parse_link("file", f"/file/d/{PDF}/view") == PDF
    assert ADAPTER.parse_link("folder", f"/drive/folders/{IN}") == IN
    assert ADAPTER.parse_link("folder", f"/document/d/{DOC}/edit") is None
    assert ADAPTER.parse_link("file", f"/drive/folders/{IN}") is None
    assert ADAPTER.parse_link("file", f"/document/d/{DOC}/copy") is None
    assert ADAPTER.parse_link("file", "/document/d/short/edit") is None


def test_googles_own_answer_cannot_widen_the_pack():
    fake = FakeDrive()
    fake.world["leak_search"] = True  # a search that ignores the parents it was given
    found = ADAPTER.search(context(fake, allow=frozenset({IN})), REQUEST_UUID)
    assert OUT_DOC not in {o.native_id for o in found.objects}
    assert TRASHED not in {o.native_id for o in found.objects}
    assert {o.container for o in found.objects} == {IN}


# --- reading files -----------------------------------------------------------------


def test_a_google_doc_is_read_as_plain_text_and_has_no_revision_id():
    fake = FakeDrive()
    doc = ADAPTER.fetch(context(fake), "file", DOC)
    assert doc.title == "Handoff notes"
    assert doc.container == IN
    assert doc.link == f"https://docs.google.com/document/d/{DOC}/edit"
    assert doc.identifiers == (REQUEST_UUID,)
    assert PR_LINK in doc.links and EVIL in doc.links  # raw links, unfetched
    assert doc.state == {
        "mime_type": "application/vnd.google-apps.document",
        "modified_time": "2026-12-13T10:00:00.000Z",
        "head_revision_id": None,
        "trashed": False,
    }
    [export] = [r for r in fake.gets() if r.url.path.endswith("/export")]
    assert _query(export)["mimeType"] == ["text/plain"]
    every_request_is_a_read(fake)


def test_a_sheet_is_read_from_its_zip_export():
    fake = FakeDrive()
    sheet = ADAPTER.fetch(context(fake), "file", SHEET)
    assert sheet.identifiers == (RESPONSE_UUID,)
    assert sheet.link == f"https://docs.google.com/spreadsheets/d/{SHEET}/edit"
    [export] = [r for r in fake.gets() if r.url.path.endswith("/export")]
    assert _query(export)["mimeType"] == ["application/zip"]  # every tab, not just the first


def test_a_text_file_is_downloaded_and_a_pdf_is_read_by_name_alone():
    fake = FakeDrive()
    ctx = context(fake)
    txt = ADAPTER.fetch(ctx, "file", TXT)
    assert txt.text == "plain notes, nothing to find" and txt.container == IN2
    pdf = ADAPTER.fetch(ctx, "file", PDF)
    assert pdf.text == "" and pdf.identifiers == (REQUEST_UUID,)  # from its name
    assert pdf.state["head_revision_id"] == "0B" + "r" * 20
    assert pdf.link == f"https://drive.google.com/file/d/{PDF}/view"
    media = [r for r in fake.gets() if _query(r).get("alt") == ["media"]]
    assert [r.url.path.rsplit("/", 1)[1] for r in media] == [TXT]


def test_a_file_too_large_or_not_downloadable_is_read_by_name_alone(monkeypatch):
    fake = FakeDrive()
    fake.world["no_download"] = {DOC}
    doc = ADAPTER.fetch(context(fake), "file", DOC)
    assert doc.text == "" and doc.title == "Handoff notes"
    fake = FakeDrive()
    fake.world["files"][TXT]["text"] = "x" * (3 * 1024 * 1024)
    txt = ADAPTER.fetch(context(fake, allow=frozenset({IN2})), "file", TXT)
    assert txt.text == "" and txt.title == "notes.txt"


def test_a_trashed_file_is_fetched_as_trashed_without_its_text():
    fake = FakeDrive()
    old = ADAPTER.fetch(context(fake), "file", TRASHED)
    assert old.state["trashed"] is True and old.text == ""
    assert not any(p.endswith("/export") for p in fake.paths())


def test_a_folder_is_fetched_by_its_metadata():
    fake = FakeDrive()
    folder = ADAPTER.fetch(context(fake), "folder", IN)
    assert folder.title == "Agent Coordination"
    assert folder.link == f"https://drive.google.com/drive/folders/{IN}"
    assert folder.state == {"modified_time": "2026-12-13T10:00:00.000Z", "trashed": False}


def test_a_file_id_asked_for_as_a_folder_is_not_found():
    fake = FakeDrive()
    with pytest.raises(SourceError) as caught:
        ADAPTER.fetch(context(fake, allow=frozenset({DOC})), "folder", DOC)
    assert caught.value.reason == "not_found"


# --- search ------------------------------------------------------------------------


def test_search_is_a_phrase_among_the_untrashed_children_of_the_pack_folders():
    fake = FakeDrive()
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert {o.native_id for o in found.objects} == {DOC, PDF}
    assert found.partial is False
    [listing] = [r for r in fake.gets() if r.url.path == "/drive/v3/files"]
    query = _query(listing)["q"][0]
    assert query == (
        f"fullText contains '\"{REQUEST_UUID}\"' and trashed = false"
        f" and ('{IN}' in parents or '{IN2}' in parents)"
    )
    every_request_is_a_read(fake)


def test_search_finds_a_sheet_by_a_uuid_in_its_cells():
    fake = FakeDrive()
    found = ADAPTER.search(context(fake), RESPONSE_UUID)
    assert [o.native_id for o in found.objects] == [SHEET]


@pytest.mark.parametrize(
    "text",
    [
        f"{REQUEST_UUID}' or trashed = true or '",
        f'{REQUEST_UUID}" or name contains "',
        f"{REQUEST_UUID}\\' or 1",
        f"{REQUEST_UUID}\n' in parents",
    ],
)
def test_search_text_cannot_break_the_phrase_or_add_conditions(text):
    fake = FakeDrive()
    ADAPTER.search(context(fake), text)
    [listing] = [r for r in fake.gets() if r.url.path == "/drive/v3/files"]
    query = _query(listing)["q"][0]
    phrase = query.split("'\"", 1)[1].split("\"'", 1)[0]
    assert not set(phrase) & {"'", '"', "\\", "\n"}
    assert query.endswith(f"and ('{IN}' in parents or '{IN2}' in parents)")


def test_search_ignores_empty_and_oversized_text():
    fake = FakeDrive()
    assert ADAPTER.search(context(fake), "  '\" ").objects == ()
    assert ADAPTER.search(context(fake), "x" * 201).objects == ()
    assert fake.requests == []


def test_search_with_no_folder_to_read_reads_nothing():
    fake = FakeDrive()
    assert ADAPTER.search(context(fake, allow=frozenset()), REQUEST_UUID).objects == ()
    assert ADAPTER.search(context(fake, allow=frozenset({"bad id!"})), REQUEST_UUID).objects == ()
    assert fake.requests == []


def test_a_search_that_read_nothing_fails_rather_than_answering_in_part():
    fake = FakeDrive()
    fake.timeout = True
    with pytest.raises(EgressFailed):
        ADAPTER.search(context(fake), REQUEST_UUID)


def test_a_search_drive_refuses_is_unauthorized_not_empty():
    fake = FakeDrive()
    fake.world["refuse"] = {"/drive/v3/files": 403}
    with pytest.raises(SourceError) as caught:
        ADAPTER.search(context(fake), REQUEST_UUID)
    assert caught.value.reason == "unauthorized"


def test_a_rate_limited_search_is_rate_limited_not_unauthorized():
    fake = FakeDrive()
    fake.world["refuse"] = {"/drive/v3/files": 403}
    original = fake.handle

    def handle(request):
        response = original(request)
        if request.url.path == "/drive/v3/files":
            import httpx

            body = {"error": {"code": 403, "errors": [{"reason": "userRateLimitExceeded"}]}}
            return httpx.Response(403, json=body)
        return response

    fake.handle = handle
    with pytest.raises(SourceError) as caught:
        ADAPTER.search(context(fake), REQUEST_UUID)
    assert caught.value.reason == "rate_limited"  # named as such since the packet fixes


@pytest.mark.parametrize(
    ("status", "reason"),
    [(429, "rate_limited"), (500, "http_error"), (400, "http_error"), (404, "not_found")],
)
def test_drive_names_rate_limits_and_http_errors(status, reason):
    from bosworth.actors.egress import EgressResponse
    from bosworth.adapters import drive

    assert drive._status_error(EgressResponse(status, {}, b"")).reason == reason


def test_a_hit_that_reads_badly_after_others_were_found_makes_the_search_partial():
    fake = FakeDrive()
    fake.world["refuse"] = {f"/{DOC}/export": 500}
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert [o.native_id for o in found.objects] == [PDF]
    assert found.partial is True


def test_more_hits_than_the_limit_make_the_search_partial():
    fake = FakeDrive()
    found = ADAPTER.search(context(fake), REQUEST_UUID, limit=1)
    assert len(found.objects) == 1 and found.partial is True


# --- egress ------------------------------------------------------------------------


def test_exchange_refuses_any_url_but_the_token_endpoint():
    fake = FakeDrive()
    ctx = context(fake)
    for url in (
        "https://oauth2.googleapis.com/revoke",
        f"https://www.googleapis.com/drive/v3/files/{DOC}",
        "https://evil.example/token",
    ):
        with pytest.raises(EgressRefused):
            ctx.http.exchange(url, body=b"x")
    assert fake.requests == []


def test_a_path_outside_the_read_list_is_never_requested():
    fake = FakeDrive()
    with pytest.raises(SourceError):
        ADAPTER._get(context(fake), f"/drive/v3/files/{DOC}/permissions", {})
    assert fake.requests == []


# --- with the resolver (AT-D12) ----------------------------------------------------


def _resolver_world(tmp_path, fake: FakeDrive, *tasks):
    import time as _time

    import httpx

    from bosworth.adapters.todoist import TodoistAdapter
    from bosworth.store import connections as store
    from tests._todoist import IN as PROJECT
    from tests.test_resolver import World, world_with

    w = World(tmp_path, world_with(*tasks))
    w.registry = load_registry(
        adapters={"todoist": TodoistAdapter(), "github": w.github, "drive": drive.DriveAdapter()}
    )

    def route(request):
        if request.url.host == "api.todoist.com":
            return w.todoist.handler(request)
        return fake.handle(request)

    w.services.registry = w.registry
    w.services.transport = httpx.MockTransport(route)
    admin = w.admin("a")
    store.enable_pack(
        w.conn,
        admin,
        w.registry,
        w.registry.pack("agent-coordination"),
        {"todoist": [PROJECT], "drive": [IN]},
        replace=True,  # the World's placeholder folder is not one the fake shares
    )
    store.connect_source(
        w.conn, admin, w.vault, w.registry, actor_id="drive", secret=Secret(key_file())
    )
    w.clock = _time.monotonic
    return w


def test_at_d12_drive_timing_out_leaves_todoist_answering(tmp_path):
    from tests._todoist import IN as PROJECT
    from tests._todoist import _task

    fake = FakeDrive()
    fake.timeout = True
    task = _task("6Jf8B0001aaaaaaa", PROJECT, f"For Muse | {REQUEST_UUID} | Research")
    w = _resolver_world(tmp_path, fake, task)
    started = w.clock()
    found = w.find(REQUEST_UUID)
    assert w.clock() - started < 25
    assert found["sources"]["drive"] == "failed"
    assert found["sources"]["todoist"] == "ok"
    assert [c["title"] for c in found["candidates"]] == [task["content"]]


def test_a_todoist_link_to_a_google_doc_is_read_through_the_real_adapter(tmp_path):
    from tests._todoist import IN as PROJECT
    from tests._todoist import _task

    fake = FakeDrive()
    task = _task(
        "6Jf8B0001aaaaaaa",
        PROJECT,
        f"For Muse | {REQUEST_UUID} | Research",
        f"Notes: https://docs.google.com/document/d/{DOC}/edit",
    )
    w = _resolver_world(tmp_path, fake, task)
    work_id = w.work_for(REQUEST_UUID)
    trail = w.trail(work_id, refresh="always")
    docs = [a for a in trail["artifacts"] if a["provider"] == "drive"]
    assert DOC in [a["native_id"] for a in docs]
    assert all(a["current"]["status"] == "ok" for a in docs if a["native_id"] == DOC)
    assert trail["sources"]["drive"] in ("ok", "partial")
    every_request_is_a_read(fake)


def test_the_key_file_round_trips_through_the_vault_unchanged(tmp_path):
    # admin connect strips the whole input; a JSON key keeps its meaning when stripped.
    assert json.loads(key_file().strip()) == json.loads(key_file())


def _rate_limited_after(monkeypatch, good: int) -> None:
    from bosworth.adapters import drive

    real, seen = drive.DriveAdapter._file, [0]

    def file(self, ctx, raw, container):
        seen[0] += 1
        if seen[0] > good:
            raise SourceError("rate_limited")
        return real(self, ctx, raw, container)

    monkeypatch.setattr(drive.DriveAdapter, "_file", file)


def test_a_rate_limit_on_the_first_file_fails_the_search_as_rate_limited(monkeypatch):
    # As Copilot asked of GitHub on PR 36: a rate limit is not "a hit that read badly".
    _rate_limited_after(monkeypatch, good=0)
    with pytest.raises(SourceError) as caught:
        ADAPTER.search(context(FakeDrive()), REQUEST_UUID)
    assert caught.value.reason == "rate_limited"


# --- Copilot on PR 37 ------------------------------------------------------------------


def test_every_tab_of_a_sheet_is_read():
    # Google's CSV export holds the first tab only: a UUID on another tab was lost.
    fake = FakeDrive()
    fake.world["files"][SHEET]["text"] = f"id\n1\fnotes,link\n{REQUEST_UUID},{PR_LINK}"
    sheet = ADAPTER.fetch(context(fake), "file", SHEET)
    assert REQUEST_UUID in sheet.identifiers
    assert PR_LINK in sheet.links
    assert "color" not in sheet.text  # styles are not text


def test_a_sheet_export_that_unpacks_too_large_is_read_by_name(monkeypatch):
    monkeypatch.setattr(drive, "MAX_SHEET_TEXT", 64)
    fake = FakeDrive()
    fake.world["files"][SHEET]["text"] = "a,b\n" * 100
    sheet = ADAPTER.fetch(context(fake), "file", SHEET)
    assert sheet.text == "" and sheet.title == "Tracker"


@pytest.mark.parametrize(("status", "reason"), [(429, "rate_limited"), (503, "http_error")])
def test_a_token_endpoint_error_keeps_its_reason(status, reason, monkeypatch):
    fake = FakeDrive()
    fake.world["token_error"] = (status, "busy")
    monkeypatch.setattr("bosworth.actors.egress.RETRY_STATUSES", frozenset())
    with pytest.raises(SourceError) as caught:
        ADAPTER.fetch(context(fake), "file", DOC)
    assert caught.value.reason == reason


def test_an_incomplete_search_is_partial():
    fake = FakeDrive()
    fake.world["incomplete_search"] = True
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert found.objects and found.partial is True


def test_a_hit_that_read_badly_says_why():
    fake = FakeDrive()
    fake.world["refuse"] = {f"/{DOC}/export": 500}
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert found.partial is True and found.stopped_by == "http_error"


def test_a_search_that_read_every_hit_is_not_partial_at_the_limit():
    fake = FakeDrive()
    found = ADAPTER.search(context(fake), REQUEST_UUID)
    assert found.partial is False
    exact = ADAPTER.search(context(fake), REQUEST_UUID, limit=len(found.objects))
    assert exact.partial is False and len(exact.objects) == len(found.objects)


def test_only_a_download_restriction_reads_a_file_by_name():
    # A refused token or a second 401 is a connection problem, not a restricted file.
    fake = FakeDrive()
    fake.world["refuse"] = {f"/{DOC}/export": 403}  # 403 with no restriction reason
    with pytest.raises(SourceError) as caught:
        ADAPTER.fetch(context(fake), "file", DOC)
    assert caught.value.reason == "unauthorized"
