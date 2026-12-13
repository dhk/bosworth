"""A fake Todoist API v1 for the adapter tests (PR 6).

The fixtures are synthetic and sanitized: made-up IDs, names and text, shaped like
Todoist API v1 responses as Doist's own client (``todoist-api-python`` 4.0.1) reads
them: ``{"results": [...], "next_cursor": ...}`` pages, tasks with ``id``,
``content``, ``description``, ``project_id``, ``section_id``, ``responsible_uid``,
``checked``, ``completed_at`` and ``due``, comments with ``id``, ``content``,
``posted_at``, ``item_id`` and ``project_id``. Nothing here was recorded from a real
account. The first live check runs on lobster after deploy.

``FakeTodoist`` answers GET requests from those fixtures and records every request,
so tests can check exactly what left the process.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs

import httpx

from bosworth.actors.contract import AdapterContext
from bosworth.actors.egress import EgressClient, TokenBucket
from bosworth.vault import Secret

IN = "6Jf8VQXxpwv56VQ7"  # the pack's project
OUT = "6Jf8VQXxpwv5OUT7"  # a project outside the pack
REQUEST_UUID = "7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9"
RESPONSE_UUID = "0d1c2b3a-4f5e-4a6b-8c7d-9e0f1a2b3c4d"
TOKEN = "f" * 40  # a Todoist-token-shaped stand-in, never a real token
EVIL = "https://evil.example/steal"


def _task(task_id: str, project_id: str, content: str, description: str = "", **extra):
    return {
        "id": task_id,
        "content": content,
        "description": description,
        "project_id": project_id,
        "section_id": extra.pop("section_id", None),
        "parent_id": None,
        "labels": [],
        "priority": 1,
        "due": extra.pop("due", None),
        "responsible_uid": extra.pop("responsible_uid", None),
        "checked": extra.pop("checked", False),
        "completed_at": extra.pop("completed_at", None),
        "added_at": "2026-12-01T10:00:00.000000Z",
        "updated_at": "2026-12-01T10:00:00.000000Z",
        **extra,
    }


def _comment(comment_id: str, task_id: str | None, content: str, project_id: str | None = None):
    """A task comment (``task_id``) or, with ``task_id=None``, a project comment."""
    return {
        "id": comment_id,
        "content": content,
        "posted_uid": "u1",
        "posted_at": "2026-12-02T09:30:00.000000Z",
        "item_id": task_id,
        "project_id": project_id,
        "file_attachment": None,
    }


OWNER_UID = "54321987"  # the account the token belongs to


def default_world() -> dict:
    return {
        "user": {"id": OWNER_UID, "full_name": "Test Owner", "inbox_project_id": "6Jf8INBOX"},
        "projects": {
            IN: {"id": IN, "name": "Agent Coordination", "is_archived": False},
            OUT: {"id": OUT, "name": "Private", "is_archived": False},
        },
        "tasks": [
            _task(
                "6Jf8T0001aaaaaaa",
                IN,
                "For Claude | brief",
                f"Request {REQUEST_UUID}. See https://github.com/dhk/bosworth/pull/18.",
                responsible_uid="u1",
                due={"date": "2026-12-14", "string": "Dec 14", "is_recurring": False},
                section_id="s1",
            ),
            _task("6Jf8T0002aaaaaaa", IN, "Unrelated chore"),
            _task("6Jf8T0003aaaaaaa", OUT, f"Private task {REQUEST_UUID}"),
        ],
        "comments": [
            _comment(
                "6Jf8C0001aaaaaaa",
                "6Jf8T0002aaaaaaa",
                f"From Muse | {REQUEST_UUID} | {RESPONSE_UUID} | Findings",
            ),
            _comment("6Jf8C0002aaaaaaa", "6Jf8T0003aaaaaaa", f"Outside {REQUEST_UUID}"),
        ],
    }


@dataclass
class FakeTodoist:
    world: dict = field(default_factory=default_world)
    page_size: int | None = None  # force small pages to test cursors
    status: int | None = None  # answer every request with this status
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status is not None:
            return httpx.Response(self.status, json={})
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, text="Forbidden")
        if request.method != "GET":
            return httpx.Response(405)
        path = request.url.path.removeprefix("/api/v1")
        query = {k: v[0] for k, v in parse_qs(request.url.query.decode()).items()}
        parts = path.strip("/").split("/")
        if parts == ["user"]:
            return self._one(self.world.get("user"))
        if parts == ["projects"]:
            return self._page(list(self.world["projects"].values()), query)
        if parts[0] == "projects" and len(parts) == 2:
            return self._one(self.world["projects"].get(parts[1]))
        if parts == ["tasks"]:
            rows = [t for t in self.world["tasks"] if t["project_id"] == query.get("project_id")]
            return self._page(rows, query)
        if parts[0] == "tasks" and len(parts) == 2:
            return self._one(next((t for t in self.world["tasks"] if t["id"] == parts[1]), None))
        if parts == ["comments"]:
            if "task_id" in query:
                rows = [c for c in self.world["comments"] if c["item_id"] == query["task_id"]]
            else:
                rows = [
                    c
                    for c in self.world["comments"]
                    if c["item_id"] is None and c["project_id"] == query.get("project_id")
                ]
            return self._page(rows, query)
        if parts[0] == "comments" and len(parts) == 2:
            found = next((c for c in self.world["comments"] if c["id"] == parts[1]), None)
            return self._one(found)
        return httpx.Response(404)

    def _one(self, row: dict | None) -> httpx.Response:
        return httpx.Response(200, json=row) if row else httpx.Response(404, json={})

    def _page(self, rows: list[dict], query: dict) -> httpx.Response:
        size = self.page_size or int(query.get("limit", "50"))
        start = int(query.get("cursor", "0"))
        chunk = rows[start : start + size]
        more = start + size < len(rows)
        return httpx.Response(
            200, json={"results": chunk, "next_cursor": str(start + size) if more else None}
        )

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


def context(
    fake: FakeTodoist,
    allow: frozenset[str] = frozenset({IN}),
    *,
    deadline: float | None = None,
    clock=time.monotonic,
) -> AdapterContext:
    http = EgressClient(
        tenant_id="tn_test",
        actor_id="todoist",
        hosts=frozenset({"api.todoist.com"}),
        bucket=TokenBucket(rate=1000, burst=1000),
        deadline=deadline if deadline is not None else clock() + 25,
        transport=fake.transport,
        clock=clock,
        sleep=lambda _s: None,
    )
    return AdapterContext(
        tenant_id="tn_test",
        connection_id="cn_test",
        actor_id="todoist",
        allowlist_kind="projects",
        allowlist=allow,
        credential=Secret(TOKEN),
        http=http,
    )
