"""Read-only Todoist adapter (design §6, §12; decision D8).

Bosworth holds the owner's personal API token, which Todoist issues with full read
and write access. This adapter is what keeps Bosworth read only:

* it sends GET requests only, through the ``EgressClient``, which refuses any other
  method and any host but ``api.todoist.com``;
* every request goes through ``_get``, which also refuses any path that is not one of
  the read endpoints in ``READ_ENDPOINTS`` (AT-D14);
* IDs are checked against Todoist's ID shape before they go into a URL, so text from
  a task cannot steer a request to another endpoint (AT-D11).

It reads the Todoist API v1 (``https://api.todoist.com/api/v1``), whose endpoints and
field names follow Doist's own client, ``todoist-api-python`` 4.0.1.

What it reads:

* ``check``: ``GET /user``. 200 is ``ok`` and gives the account's user ID, which
  becomes the connection's account boundary; that is how a manifest rule can tell a
  task whose responsible user is the owner. 401 or 403 is ``unauthorized``.
* ``search``: active tasks in each project of the tenant's enabled pack, and the
  comments on them, matched on task title, description and comment text (case
  insensitive). Completed tasks are not searched yet: Todoist lists them by project
  name, not ID, and that needs care with names; ``fetch`` still reads one by ID.
* ``fetch``: one project, task or comment by ID.

A task or comment shows its project only once read, so ``fetch`` reads it, checks the
project against the pack and raises ``OutsidePack`` before anything leaves the
adapter. A project is checked before it is read.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Any

from bosworth.actors.contract import (
    AdapterContext,
    CheckResult,
    SearchResult,
    SourceError,
    SourceObject,
)
from bosworth.actors.egress import EgressFailed
from bosworth.adapters._text import identifiers_in, links_in

API = "https://api.todoist.com/api/v1"
APP = "https://app.todoist.com/app"
ACTOR_ID = "todoist"

# Todoist IDs in API v1 are short alphanumeric strings (the manifest's allowlist
# pattern). Anything else never reaches a URL.
_ID = re.compile(r"^[A-Za-z0-9]{1,40}$")
_APP_PATH = re.compile(r"^/app/(?:task|project)/(?:[a-z0-9_-]*-)?([A-Za-z0-9]{1,40})$")

# The only paths this adapter may request, relative to API. Write endpoints (POST
# /tasks, /tasks/{id}/close, DELETE, /sync and so on) are absent by design.
READ_ENDPOINTS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/user$"),
    re.compile(r"^/projects$"),
    re.compile(r"^/projects/[A-Za-z0-9]{1,40}$"),
    re.compile(r"^/tasks$"),
    re.compile(r"^/tasks/[A-Za-z0-9]{1,40}$"),
    re.compile(r"^/comments$"),
    re.compile(r"^/comments/[A-Za-z0-9]{1,40}$"),
)

PAGE_SIZE = 200  # Todoist's maximum page size
MAX_PAGES = 10  # per listing: up to 2,000 tasks or comments
MAX_COMMENTS_PER_TASK = 50  # matching comments kept per task in a search, the newest
MAX_QUERY = 200


class _PageLimit(Exception):
    """A listing still had more pages after MAX_PAGES: what was read is incomplete."""


def _slug(value: str) -> str:
    """Todoist's web-link slug, as its own client builds it (Django's slugify)."""
    value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    value = re.sub(r"[^\w\s-]", "", value.lower())
    return re.sub(r"[-\s]+", "-", value).strip("-_")


def task_link(task_id: str, content: str) -> str:
    slug = _slug(content)
    return f"{APP}/task/{slug}-{task_id}" if slug else f"{APP}/task/{task_id}"


def project_link(project_id: str, name: str) -> str:
    slug = _slug(name)
    return f"{APP}/project/{slug}-{project_id}" if slug else f"{APP}/project/{project_id}"


def native_id_from_path(path: str) -> str | None:
    """The ID at the end of an ``app.todoist.com`` task or project path, if any.

    Same shape as the manifest's ``recognises`` patterns: ``/app/task/<slug>-<id>``
    or ``/app/project/<slug>-<id>``, the slug optional.
    """
    match = _APP_PATH.match(path)
    return match.group(1) if match else None


def _check_id(value: object) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise SourceError("not_found")
    return value


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


class TodoistAdapter:
    actor_id = ACTOR_ID
    egress_hosts = frozenset({"api.todoist.com"})

    # -- transport -------------------------------------------------------------

    def _get(self, ctx: AdapterContext, path: str, params: Mapping[str, str] | None = None) -> Any:
        if not any(rule.match(path) for rule in READ_ENDPOINTS):
            raise SourceError("unexpected")  # a path outside the read list is a bug
        response = ctx.http.get(
            f"{API}{path}",
            headers={
                "Authorization": f"Bearer {ctx.credential.reveal()}",
                "Accept": "application/json",
            },
            params=params,
        )
        if response.status_code in (401, 403):
            raise SourceError("unauthorized")
        if response.status_code == 404:
            raise SourceError("not_found")
        if response.status_code == 429:
            raise SourceError("rate_limited")
        if response.status_code != 200:
            raise SourceError("http_error")
        try:
            return json.loads(response.content)
        except ValueError:
            raise SourceError("unexpected") from None

    def _pages(
        self, ctx: AdapterContext, path: str, params: Mapping[str, str]
    ) -> Iterator[list[dict[str, Any]]]:
        """A listing's pages, read once per tool call: a later read of the same listing in
        the same call is served from the context's memo. Only a whole listing is kept;
        one cut short by an error or the page limit is read again next time."""
        key = (path, tuple(sorted(params.items())))
        kept = ctx.memo.get(key)
        if isinstance(kept, list):
            yield from kept
            return
        read: list[list[dict[str, Any]]] = []
        for page in self._read_pages(ctx, path, params):
            read.append(page)
            yield page
        ctx.memo[key] = read

    def _read_pages(
        self, ctx: AdapterContext, path: str, params: Mapping[str, str]
    ) -> Iterator[list[dict[str, Any]]]:
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            query = dict(params, limit=str(PAGE_SIZE))
            if cursor:
                query["cursor"] = cursor
            body = self._get(ctx, path, query)
            if not isinstance(body, dict) or not isinstance(body.get("results"), list):
                raise SourceError("unexpected")
            yield [r for r in body["results"] if isinstance(r, dict)]
            cursor = body.get("next_cursor")
            if not isinstance(cursor, str) or not cursor:
                return
        raise _PageLimit

    # -- operations ------------------------------------------------------------

    def check(self, ctx: AdapterContext) -> CheckResult:
        try:
            user = self._get(ctx, "/user")
        except SourceError as exc:
            if exc.reason == "unauthorized":
                return CheckResult("unauthorized")
            return CheckResult("unreachable")
        user_id = user.get("id") if isinstance(user, dict) else None
        if isinstance(user_id, int) and not isinstance(user_id, bool):
            user_id = str(user_id)
        if not (isinstance(user_id, str) and _ID.match(user_id)):
            return CheckResult("unreachable")  # answered, but not as Todoist answers
        return CheckResult("ok", account_boundary=user_id)

    def parse_link(self, kind: str, path: str) -> str | None:
        """The native ID in a web-link path the manifest recognises, or ``None``."""
        if kind not in ("task", "project") or not path.startswith(f"/app/{kind}/"):
            return None
        return native_id_from_path(path)

    def search(self, ctx: AdapterContext, text: str, *, limit: int = 20) -> SearchResult:
        """Find tasks and comments holding ``text`` in the pack's projects.

        ``limit`` counts work items, not hits: a task and every matching comment on it
        are one item, as are a project's own matching comments. A long handoff thread
        whose every comment carries the request UUID therefore cannot crowd out a later
        task. A task's matching comments stop at MAX_COMMENTS_PER_TASK.
        """
        needle = (text or "").strip().lower()
        if not needle or len(needle) > MAX_QUERY:
            return SearchResult(())
        found: list[SourceObject] = []
        items: set[tuple[str, str]] = set()
        partial = False

        def admit(item: tuple[str, str]) -> bool:
            if item in items:
                return True
            if len(items) >= limit:
                return False
            items.add(item)
            return True

        def keep(matching: list[SourceObject], item: tuple[str, str]) -> bool:
            nonlocal partial
            if len(matching) > MAX_COMMENTS_PER_TASK:
                # Keep the newest: the latest handoff matters most to whoever resumes.
                partial = True
                matching.sort(key=lambda c: str(c.state.get("posted_at") or ""))
                matching = matching[-MAX_COMMENTS_PER_TASK:]
            if matching and not admit(item):
                return False
            found.extend(matching)
            return True

        def comments(project_id: str, item: tuple[str, str], task_id: str | None) -> bool:
            matching: list[SourceObject] = []
            try:
                for c in self._comments(ctx, project_id, task_id=task_id):
                    if needle in c.text.lower():
                        matching.append(c)
            except (EgressFailed, _PageLimit):
                # Cut short: what was already matched is still evidence. Keep it, then
                # let the handler below report the search as partial.
                keep(matching, item)
                raise
            return keep(matching, item)

        try:
            for project_id in sorted(ctx.allowlist):
                project_id = _check_id(project_id)
                for page in self._pages(ctx, "/tasks", {"project_id": project_id}):
                    for raw in page:
                        task = self._task(raw, comment_count=None)
                        if task is None or task.container != project_id:
                            continue
                        item = ("task", task.native_id)
                        if needle in f"{task.title}\n{task.text}".lower():
                            if not admit(item):
                                return SearchResult(tuple(found), partial=True)
                            found.append(task)
                        if not comments(project_id, item, task.native_id):
                            return SearchResult(tuple(found), partial=True)
                # Project-level comments.
                if not comments(project_id, ("project", project_id), None):
                    return SearchResult(tuple(found), partial=True)
        except EgressFailed as exc:
            if not found:
                raise  # nothing to show: the caller reports the source as failed
            return SearchResult(tuple(found), partial=True, stopped_by=exc.reason)
        except _PageLimit:
            return SearchResult(tuple(found), partial=True)
        return SearchResult(tuple(found), partial=partial)

    def fetch(
        self, ctx: AdapterContext, kind: str, native_id: str, *, link: str | None = None
    ) -> SourceObject:
        native_id = _check_id(native_id)
        if kind == "project":
            ctx.require_in_pack(native_id, link=link)
            raw = self._get(ctx, f"/projects/{native_id}")
            project = self._project(raw)
            if project is None or project.native_id != native_id:
                raise SourceError("unexpected")
            return project
        if kind == "task":
            raw = self._get(ctx, f"/tasks/{native_id}")
            task = self._task(raw, comment_count=None)
            if task is None or task.native_id != native_id:
                raise SourceError("unexpected")
            ctx.require_in_pack(task.container, link=link or task.link)
            count: int | None
            try:
                count = sum(1 for _ in self._comments(ctx, task.container, task_id=native_id))
            except _PageLimit:
                count = None  # more comments than we read: unknown, not a wrong number
            return replace(task, state=dict(task.state, comment_count=count))
        if kind == "comment":
            raw = self._get(ctx, f"/comments/{native_id}")
            if not isinstance(raw, dict):
                raise SourceError("unexpected")
            claimed = raw.get("project_id")
            task_id = raw.get("item_id") or raw.get("task_id")
            if isinstance(task_id, str):
                # A task comment belongs to its task's project, whatever the row claims.
                parent = self._task(
                    self._get(ctx, f"/tasks/{_check_id(task_id)}"), comment_count=None
                )
                if parent is None or parent.native_id != task_id:
                    raise SourceError("unexpected")
                project_id = parent.container
                ctx.require_in_pack(project_id, link=link or parent.link)
                if claimed and claimed != project_id:
                    raise SourceError("unexpected")
            elif isinstance(claimed, str):
                project_id = _check_id(claimed)
                ctx.require_in_pack(project_id, link=link)
            else:
                raise SourceError("unexpected")
            comment = self._comment(raw, project_id, task_id=task_id)
            if comment is None or comment.native_id != native_id:
                raise SourceError("unexpected")
            return comment
        raise SourceError("not_found")

    # -- reading objects -------------------------------------------------------

    def _comments(
        self, ctx: AdapterContext, project_id: str, *, task_id: str | None = None
    ) -> Iterator[SourceObject]:
        """Comments on one task, or (no ``task_id``) on the project itself."""
        params = {"task_id": task_id} if task_id else {"project_id": project_id}
        for page in self._pages(ctx, "/comments", params):
            for raw in page:
                comment = self._comment(raw, project_id, task_id=task_id)
                if comment is not None:
                    yield comment

    def _project(self, raw: object) -> SourceObject | None:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            return None
        project_id = raw["id"]
        if not _ID.match(project_id):
            return None
        name = _text(raw.get("name"))
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="project",
            native_id=project_id,
            container=project_id,
            title=name,
            link=project_link(project_id, name),
            state={
                "name": name,
                "archived": bool(raw.get("is_archived", raw.get("archived", False))),
            },
        )

    def _task(self, raw: object, *, comment_count: int | None) -> SourceObject | None:
        if not isinstance(raw, dict):
            return None
        task_id, project_id = raw.get("id"), raw.get("project_id")
        if not (isinstance(task_id, str) and _ID.match(task_id)):
            return None
        if not (isinstance(project_id, str) and _ID.match(project_id)):
            return None
        content = _text(raw.get("content"))
        description = _text(raw.get("description"))
        due = raw.get("due")
        state: dict[str, object] = {
            "completed": bool(raw.get("checked")) or raw.get("completed_at") is not None,
            "due": due.get("date") if isinstance(due, dict) else None,
            "responsible_uid": raw.get("responsible_uid"),
            "section_id": raw.get("section_id"),
            "comment_count": comment_count,
        }
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="task",
            native_id=task_id,
            container=project_id,
            title=content,
            link=task_link(task_id, content),
            state=state,
            identifiers=identifiers_in(content, description),
            links=links_in(description),
            text=description,
        )

    def _comment(self, raw: object, project_id: str, *, task_id: str | None) -> SourceObject | None:
        """Build a comment, or drop a row that belongs to another task or project.

        ``task_id`` is the task the comment must sit on; ``None`` means a project
        comment, which must name ``project_id`` and no task.
        """
        if not isinstance(raw, dict):
            return None
        comment_id = raw.get("id")
        if not (isinstance(comment_id, str) and _ID.match(comment_id)):
            return None
        row_task = raw.get("item_id") or raw.get("task_id")
        row_project = raw.get("project_id")
        if task_id is not None:
            if row_task != task_id or row_project not in (None, project_id):
                return None
        elif row_task or row_project != project_id:
            return None
        content = _text(raw.get("content"))
        # Todoist has no web link to a comment itself; link to what it sits on.
        on = f"task/{task_id}" if task_id is not None else f"project/{project_id}"
        link = f"{APP}/{on}"
        return SourceObject(
            actor_id=ACTOR_ID,
            kind="comment",
            native_id=comment_id,
            container=project_id,
            title="",
            link=link,
            state={"posted_at": raw.get("posted_at")},
            identifiers=identifiers_in(content),
            links=links_in(content),
            text=content,
        )


ADAPTER = TodoistAdapter()
