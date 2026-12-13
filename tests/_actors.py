"""Fake adapters, a recording transport and an MCP app with tools, for PR 4 tests.

Nothing here talks to a real source. Fake adapters call only the hosts their manifest
lists, through the ``EgressClient`` they are given, and the transport records every
request so tests can check what left the process (AT-D10).
"""

from __future__ import annotations

import json
import secrets
import string
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from starlette.testclient import TestClient

from bosworth.actors.contract import AdapterContext, CheckResult, SearchResult
from bosworth.actors.registry import MANIFEST_ROOT, Registry, load_registry
from bosworth.app import create_app
from bosworth.audit import MemoryAuditSink
from bosworth.auth.keys import JwksKeySource
from bosworth.config import load_settings
from bosworth.policy import ADMIN_WRITE, operator_scope
from bosworth.store import repository
from bosworth.store.db import open_store
from tests._issuer import BASE_URL, ISSUER, RESOURCE
from tests.conftest import write_vault_key

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
OWNER = "user_owner"  # the local test issuer's default subject
OTHER = "user_other"


def canary_github_token() -> str:
    """A GitHub-shaped token made at run time, so no literal sits in the repository."""
    alphabet = string.ascii_letters + string.digits
    return "gh" + "p_" + "".join(secrets.choice(alphabet) for _ in range(36))


@dataclass
class Recorder:
    """An httpx transport that records requests and answers from a script."""

    status: int = 200
    body: dict[str, object] = field(default_factory=lambda: {"ok": True})
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, json=self.body)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def dump(self) -> str:
        return "\n".join(
            f"{r.method} {r.url} {json.dumps(dict(r.headers))} {r.content!r}" for r in self.requests
        )


class FakeAdapter:
    """Checks by calling ``https://<first host>/me`` with the stored credential."""

    def __init__(
        self,
        actor_id: str,
        hosts: frozenset[str],
        *,
        expires_at: str | None = None,
        raise_with_secret: bool = False,
    ) -> None:
        self.actor_id = actor_id
        self.egress_hosts = hosts
        self.expires_at = expires_at
        self.raise_with_secret = raise_with_secret
        self.fetched: list[str] = []

    def check(self, ctx: AdapterContext) -> CheckResult:
        host = sorted(self.egress_hosts)[0]
        response = ctx.http.get(
            f"https://{host}/me",
            headers={"Authorization": f"Bearer {ctx.credential.reveal()}"},
        )
        if self.raise_with_secret:
            # A careless adapter: its error carries the credential. Logs must not.
            raise RuntimeError(f"check failed with {ctx.credential.reveal()}")
        if response.status_code == 401:
            return CheckResult("unauthorized")
        return CheckResult("ok", account_boundary="acct_1", expires_at=self.expires_at)

    def search(self, ctx: AdapterContext, text: str, *, limit: int = 20) -> SearchResult:
        return SearchResult(())

    def fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, *, link: str | None = None
    ) -> str:
        # Every fake object is its own container, so the pack check comes first.
        ctx.require_in_pack(native_id, link=link)
        host = sorted(self.egress_hosts)[0]
        ctx.http.get(f"https://{host}/objects/{native_id}")
        self.fetched.append(native_id)
        return native_id


def fake_adapters(registry_root: Path = MANIFEST_ROOT, **options: object) -> dict[str, object]:
    """One fake adapter per manifest under ``registry_root``."""
    plain = load_registry(registry_root, adapters={})
    return {
        actor_id: FakeAdapter(actor_id, actor.manifest.egress_hosts, **options)  # type: ignore[arg-type]
        for actor_id, actor in plain.actors.items()
    }


@dataclass
class ToolWorld:
    client: TestClient
    db_path: Path
    key_path: str
    tenant_a: str
    tenant_b: str
    registry: Registry
    recorder: Recorder

    def admin(self, tenant_id: str):
        conn = open_store(self.db_path)
        return conn, operator_scope(
            tenant_id=tenant_id, operation=ADMIN_WRITE, audit=MemoryAuditSink(), actor="tester"
        )


def build_tool_world(
    tmp_path: Path,
    issuer,
    clock,
    *,
    registry: Registry | None = None,
    recorder: Recorder | None = None,
) -> ToolWorld:
    db_path = tmp_path / "bosworth.db"
    key_path = write_vault_key(tmp_path / "vault-key")
    conn = open_store(db_path)
    audit = MemoryAuditSink()
    a = repository.create_tenant(conn, name="A", audit=audit, actor="tester")
    b = repository.create_tenant(conn, name="B", audit=audit, actor="tester")
    for tenant, subject in ((a, OWNER), (b, OTHER)):
        scope = operator_scope(
            tenant_id=tenant.tenant_id, operation=ADMIN_WRITE, audit=audit, actor="tester"
        )
        repository.add_member(conn, scope, issuer=ISSUER, subject=subject, role="owner")
    conn.close()
    registry = registry or load_registry(adapters=fake_adapters())
    recorder = recorder or Recorder()
    settings = load_settings(
        {
            "BOSWORTH_ENV": "test",
            "BOSWORTH_VERIFIER": "local_test",
            "BOSWORTH_ISSUER": ISSUER,
            "BOSWORTH_RESOURCE_URL": RESOURCE,
            "BOSWORTH_DB_PATH": str(db_path),
            "BOSWORTH_VAULT_KEY_FILE": key_path,
        }
    )
    app = create_app(
        settings,
        key_source=JwksKeySource(issuer.fetch_jwks, clock=clock),
        clock=clock,
        registry=registry,
        egress_transport=recorder.transport,
    )
    client = TestClient(app, base_url=BASE_URL)
    return ToolWorld(client, db_path, key_path, a.tenant_id, b.tenant_id, registry, recorder)


def rpc(client: TestClient, token: str, method: str, params: dict | None = None) -> dict:
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def call_tool(client: TestClient, token: str, name: str, arguments: dict | None = None) -> dict:
    """Return the tool's ``result``: ``structuredContent`` or ``isError`` with text."""
    body = rpc(client, token, "tools/call", {"name": name, "arguments": arguments or {}})
    assert "result" in body, body
    return body["result"]


def tool_error(result: dict) -> str | None:
    if not result.get("isError"):
        return None
    return " ".join(c.get("text", "") for c in result.get("content", []))
