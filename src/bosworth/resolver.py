"""Find work and recover its trail from the connected sources (design §7.1, §7.2, §11.1).

The resolver never names a provider. Everything it knows about a source comes from
that actor's manifest (which identifiers and links it recognises, what it can search,
which state fields it reports, which rules make an intervention) and from the work
pack (which identifiers mark the work, and which titles mark a brief or its findings).
A new actor joins by adding its manifest and adapter (AT-D13).

Resolution is deterministic and bounded:

1. **Seed** from the work item's request and response UUIDs.
2. **Search** every connected actor whose manifest says it can search for them. A hit
   counts only if the identifier is really in it; that is a verified link to the work.
3. **Expand** links found in those hits: a link a manifest recognises is parsed to a
   native ID and fetched from its own actor, inside the pack; anything else is never
   fetched (AT-D11). At most 2 hops from the seed, 50 artifacts, 25 seconds.
4. **Relate**: a shared identifier is ``mentions_identifier`` and a direct link is
   ``links_to``, both ``verified``. Two artifacts of the same kind with near-identical
   titles are ``duplicate_candidate``: ``candidate`` only, never merged, and
   ``conflicting`` when they disagree on a state field one of their manifest's rules
   decides on (AT-D2, AT-D4). A title match never attaches anything (AT-D1).
5. **Current state** is the latest observation, ``fresh`` for 15 minutes. A failed
   fetch keeps every earlier version and reports ``not_found``, ``inaccessible`` or
   ``unknown`` (AT-D5).
6. **Interventions** come from the manifests' rules over current state, plus
   ``missing_deliverable`` (a brief with no findings), ``reconnect_source`` and
   ``stale_source``. Each cites the observations it rests on.

Bosworth only reads sources. Everything it writes is its own registry and journal,
and writing the same thing twice is a no-op (AT-E4).
"""

from __future__ import annotations

import difflib
import logging
import re
import sqlite3
from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from bosworth.actors.contract import (
    AdapterContext,
    OutsidePack,
    SearchResult,
    SourceError,
    SourceObject,
)
from bosworth.actors.egress import EgressFailed
from bosworth.actors.pack import NextActionRule, StageRule, WorkPack
from bosworth.actors.registry import Actor
from bosworth.capabilities import (
    CHECK_INTERVAL,
    TOOL_DEADLINE_SECONDS,
    Services,
    adapter_context,
    check_due,
    run_check,
)
from bosworth.policy import TenantScope
from bosworth.store import artifacts, repository
from bosworth.store import connections as store
from bosworth.store.connections import UNVERIFIED_ACCOUNT, Connection
from bosworth.store.repository import SourceRef

log = logging.getLogger(__name__)

FRESH_FOR = timedelta(minutes=15)
MAX_HOPS = 2
MAX_ARTIFACTS = 50
# Of those, comments take at most MAX_COMMENTS (the newest kept), so a long handoff
# thread cannot crowd out what it links to; linked items may push comments down to
# MIN_COMMENTS, the newest, which hold the latest handoff.
MAX_COMMENTS = 30
MIN_COMMENTS = 10
MAX_KEPT_LINKS = 50  # recognised links kept with one artifact's observation
MAX_QUERY = 500
MAX_LIMIT = 20
DUPLICATE_RATIO = 0.9
MAX_TITLE = 300
UUID_KINDS = ("request_uuid", "response_uuid")
STAGE_ORDER = ("brief", "research", "findings", "review", "coordination", "engineering", "delivery")
REFRESH_MODES = frozenset({"if_stale", "always", "never"})
_URL = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
# Worst wins when one actor sees several outcomes in one call.
_SEVERITY = {"ok": 0, "partial": 1, "rate_limited": 2, "failed": 3}
# Why a source is not ok in this call: the reason that set its status (spec change 5).
REASONS = frozenset(
    {
        "deadline",  # the tool call's time ran out before the source answered in full
        "rate_limited",  # the source said slow down
        "timeout",  # one request took too long
        "network",  # no connection to the source
        "unavailable",  # the source kept answering with server errors until time ran out
        "too_large",  # an answer passed the size cap
        "http_error",  # the source answered with an HTTP error status
        "unexpected",  # it answered, but not as that source answers
        "internal",  # a bug in Bosworth's reader
        "result_limit",  # more matches than a search keeps
        "artifact_limit",  # over the trail's artifact limit
    }
)


def _now_iso(now: datetime) -> str:
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _title(text: str) -> str:
    return " ".join(text.split())[:MAX_TITLE]


def _plain(value: object) -> object:
    """A state value as JSON can hold it; anything else becomes text."""
    if value is None or isinstance(value, str | bool | int | float):
        return value
    return str(value)


# --- the sources, for one call --------------------------------------------------------


class _Sources:
    """The tenant's connected actors for one tool call: contexts, statuses, deadline."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        scope: TenantScope,
        services: Services,
        seconds: float = TOOL_DEADLINE_SECONDS,
    ) -> None:
        self.conn = conn
        self.scope = scope
        self.services = services
        self.deadline = services.monotonic() + seconds
        self.allow = store.enabled_actors(conn, scope, services.registry)
        found = (services.registry.pack(p) for p in store.enabled_packs(conn, scope))
        self.packs: list[WorkPack] = [p for p in found if p is not None]
        self.status: dict[str, str] = {}
        self.read_ok: set[str] = set()  # actors read successfully in this call
        self.reasons: dict[str, str] = {}  # why each actor's status is not ok (REASONS)
        self.connections: dict[str, Connection] = {}
        self._contexts: dict[str, AdapterContext | None] = {}
        self._stack = ExitStack()

    def __enter__(self) -> _Sources:
        return self

    def __exit__(self, *exc: object) -> None:
        self._stack.close()

    def actors(self) -> list[Actor]:
        found = (self.services.registry.actor(a) for a in sorted(self.allow))
        return [a for a in found if a is not None]

    def actor(self, actor_id: str) -> Actor | None:
        return self.services.registry.actor(actor_id) if actor_id in self.allow else None

    def time_left(self) -> bool:
        return self.services.monotonic() < self.deadline

    def out_of_time(self, actor_id: str) -> None:
        """The deadline stopped a read. If this call already read the source well, what
        is missing is the rest of the answer (``partial``), not the source (``failed``)."""
        self.mark(actor_id, "partial" if actor_id in self.read_ok else "failed", "deadline")

    def _egress_failed(self, actor_id: str, reason: str) -> None:
        if reason == "rate_limited":
            self.mark(actor_id, "rate_limited", "rate_limited")
        elif reason == "deadline":
            self.out_of_time(actor_id)
        else:
            self.mark(actor_id, "failed", reason if reason in REASONS else "network")

    def _source_error(self, actor_id: str, reason: str) -> None:
        if reason == "unauthorized":
            self.status[actor_id] = "needs_reauth"
            self.reasons.pop(actor_id, None)  # the status says why; an older reason doesn't
        elif reason == "rate_limited":
            self.mark(actor_id, "rate_limited", "rate_limited")
        else:
            self.mark(actor_id, "failed", reason if reason in REASONS else "unexpected")

    def mark(self, actor_id: str, status: str, reason: str) -> None:
        """Set the actor's status if it is worse than what it has, with why (REASONS)."""
        current = self.status.get(actor_id, "ok")
        if current not in _SEVERITY:
            return  # not_configured, needs_reauth or unavailable already says it
        if _SEVERITY.get(status, 3) > _SEVERITY[current]:
            self.status[actor_id] = status
            self.reasons[actor_id] = reason
        elif status == current:
            self.reasons.setdefault(actor_id, reason)

    def reason(self, actor_id: str, status: str) -> str | None:
        """Why the actor read as ``status`` in this call, if this call set it."""
        if self.status.get(actor_id) != status:
            return None
        return self.reasons.get(actor_id)

    def static_status(self, actor: Actor) -> str:
        """The actor's status without calling it: for actors this call did not touch."""
        if actor.id in self.status:
            return self.status[actor.id]
        if actor.adapter is None:
            return "unavailable"
        connection = store.active_connection(self.conn, self.scope, actor.id)
        if connection is None:
            return "not_configured"
        visible = connection.visible_status(self.services.now())
        if visible in ("expired", "revoked") or connection.status == "unauthorized":
            return "needs_reauth"
        return "ok" if connection.status == "ok" else "failed"

    def owner(self, actor_id: str) -> str | None:
        """The owner's account in that source, once a check has learned it."""
        connection = self.connections.get(actor_id) or store.active_connection(
            self.conn, self.scope, actor_id
        )
        if connection is None or connection.account_boundary == UNVERIFIED_ACCOUNT:
            return None
        return connection.account_boundary

    def account(self, actor_id: str) -> str:
        connection = self.connections.get(actor_id) or store.active_connection(
            self.conn, self.scope, actor_id
        )
        return connection.account_boundary if connection else UNVERIFIED_ACCOUNT

    def context(self, actor: Actor) -> AdapterContext | None:
        if actor.id not in self._contexts:
            self._contexts[actor.id] = self._open(actor)
        return self._contexts[actor.id]

    def _open(self, actor: Actor) -> AdapterContext | None:
        if actor.adapter is None:
            self.status[actor.id] = "unavailable"
            return None
        connection = store.active_connection(self.conn, self.scope, actor.id)
        if connection is None:
            self.status[actor.id] = "not_configured"
            return None
        allow = self.allow.get(actor.id, frozenset())
        now = self.services.now()
        if (
            check_due(connection, now)
            and self.time_left()
            and store.claim_check(
                self.conn, self.scope, connection.connection_id, now=now, interval=CHECK_INTERVAL
            )
        ):
            # Learn the account (the owner, for manifest rules) and whether the
            # credential still works before reading anything with it.
            connection = run_check(
                self.conn, self.scope, self.services, actor, connection, allow, self.deadline
            )
        visible = connection.visible_status(self.services.now())
        if visible in ("expired", "revoked") or connection.status == "unauthorized":
            self.status[actor.id] = "needs_reauth"
            return None
        self.connections[actor.id] = connection
        context = self._stack.enter_context(
            adapter_context(
                self.conn, self.scope, self.services, actor, connection, allow, self.deadline
            )
        )
        if context is None:
            self.status[actor.id] = "needs_reauth"
            return None
        self.status.setdefault(actor.id, "ok")
        return context

    def search(self, actor: Actor, text: str) -> tuple[SourceObject, ...]:
        manifest_search = actor.manifest.search
        context = self.context(actor)
        if context is None or manifest_search is None:
            return ()
        if not self.time_left():
            self.out_of_time(actor.id)
            return ()
        try:
            result = actor.adapter.search(  # type: ignore[union-attr]
                context, text, limit=manifest_search.max_results
            )
        except EgressFailed as exc:
            self._egress_failed(actor.id, exc.reason)
            return ()
        except SourceError as exc:
            self._source_error(actor.id, exc.reason)
            return ()
        except Exception:
            log.exception("%s search failed", actor.id)
            self.mark(actor.id, "failed", "internal")
            return ()
        if not isinstance(result, SearchResult):
            self.mark(actor.id, "failed", "unexpected")
            return ()
        objects = tuple(
            o for o in result.objects if isinstance(o, SourceObject) and o.actor_id == actor.id
        )
        if result.partial:
            limited = result.stopped_by == "rate_limited"
            why = result.stopped_by if result.stopped_by in REASONS else "result_limit"
            self.mark(actor.id, "rate_limited" if limited else "partial", why)
        if objects or not result.partial:
            # It answered with evidence (even if not all of it): the source was read.
            self.read_ok.add(actor.id)
        return objects

    def fetch(
        self, actor: Actor, kind: str, native_id: str, link: str | None
    ) -> SourceObject | str:
        """The object, or why not: ``not_found``, ``inaccessible``, ``outside_pack``,
        ``not_connected`` or ``failed``."""
        if "fetch" not in actor.manifest.operations:
            return "not_connected"
        context = self.context(actor)
        if context is None:
            return "not_connected"
        if not self.time_left():
            self.out_of_time(actor.id)
            return "failed"
        try:
            found = actor.adapter.fetch(context, kind, native_id, link=link)  # type: ignore[union-attr]
        except OutsidePack:
            return "outside_pack"
        except SourceError as exc:
            if exc.reason == "not_found":
                return "not_found"
            if exc.reason == "unauthorized":
                return "inaccessible"
            self._source_error(actor.id, exc.reason)
            return "failed"
        except EgressFailed as exc:
            self._egress_failed(actor.id, exc.reason)
            return "failed"
        except Exception:
            log.exception("%s fetch failed", actor.id)
            self.mark(actor.id, "failed", "internal")
            return "failed"
        if (
            not isinstance(found, SourceObject)
            or found.actor_id != actor.id
            or found.native_id != native_id
        ):
            self.mark(actor.id, "failed", "unexpected")
            return "failed"
        self.read_ok.add(actor.id)
        return found


# --- routing ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LinkTarget:
    actor_id: str
    kind: str
    native_id: str | None
    url: str


@dataclass(slots=True)
class Route:
    """What a query is, by the manifests and packs (design §7.1, routing)."""

    uuids: list[str] = field(default_factory=list)
    links: list[LinkTarget] = field(default_factory=list)
    native: list[tuple[str, str, str]] = field(default_factory=list)  # actor, kind, value
    free_text: str | None = None
    patterns: list[str] = field(default_factory=list)


def _uuid_rules(sources: _Sources) -> list[tuple[str, re.Pattern[str]]]:
    # Every pack's patterns, enabled or not: recognising an identifier reads nothing,
    # and registered work must be found even before a pack is enabled.
    return [
        (i.kind, i.pattern)
        for pack in sources.services.registry.packs.values()
        for i in pack.identifiers
        if i.kind in UUID_KINDS
    ]


def _stage_rules(sources: _Sources) -> list[StageRule]:
    return [rule for pack in sources.packs for rule in pack.stages]


def parse_link(sources: _Sources, url: str) -> LinkTarget | None:
    """Which actor owns a link, by its manifest, and its native ID by its adapter."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    for actor in sources.actors():
        for rule in actor.manifest.links:
            if rule.host == host and rule.path.fullmatch(parts.path):
                parser = getattr(actor.adapter, "parse_link", None)
                native = parser(rule.object, parts.path) if callable(parser) else None
                return LinkTarget(actor.id, rule.object, native, url)
    return None


def route(sources: _Sources, query: str) -> Route:
    found = Route()
    lowered = query.lower()
    for kind, pattern in _uuid_rules(sources):
        for match in pattern.finditer(lowered):
            if match.group(0) not in found.uuids:
                found.uuids.append(match.group(0))
                found.patterns.append(f"pack:{kind}")
    for url in _URL.findall(query):
        target = parse_link(sources, url.rstrip(".,;:!?"))
        if target is not None:
            found.links.append(target)
            found.patterns.append(f"{target.actor_id}:link:{target.kind}")
    for actor in sources.actors():
        for rule in actor.manifest.identifiers:
            if rule.pattern.fullmatch(query.strip()):
                found.native.append((actor.id, rule.object, query.strip()))
                found.patterns.append(f"{actor.id}:{rule.name}")
    if not (found.uuids or found.links or found.native):
        found.free_text = query.strip()
        found.patterns.append("free_text")
    return found


def _carries(obj: SourceObject, value: str) -> bool:
    """Whether the object itself holds the identifier: a search hit counts only then."""
    return value in {i.lower() for i in obj.identifiers} or value in obj.title.lower()


# --- the trail being built --------------------------------------------------------------


@dataclass(slots=True)
class Artifact:
    ref: SourceRef
    actor_id: str
    status: str = "ok"  # ok | not_found | inaccessible
    freshness: str = "unknown"  # fresh | stale | unknown
    current: artifacts.Current | None = None
    hop: int = 0
    # Links to follow: from a live read in this call, else the recognised links kept
    # with the last observation (IDs and links only, design §10).
    links: tuple[str, ...] = ()
    when: str = ""  # the source's own time for the object, where its manifest names one

    @property
    def id(self) -> str:
        return self.ref.source_ref_id

    @property
    def title(self) -> str:
        return self.current.title if self.current else ""

    @property
    def identifiers(self) -> tuple[str, ...]:
        if self.current is None:
            return ()
        found = self.current.facts.get("identifiers")
        return tuple(found) if isinstance(found, list) else ()

    @property
    def state(self) -> dict[str, object]:
        if self.current is None:
            return {}
        found = self.current.facts.get("state")
        return dict(found) if isinstance(found, dict) else {}


class _Builder:
    """Registers what the sources return and relates it, within the bounds."""

    def __init__(self, sources: _Sources) -> None:
        self.sources = sources
        self.conn = sources.conn
        self.scope = sources.scope
        self.items: dict[str, Artifact] = {}
        self.outside: list[dict[str, object]] = []
        self.missing: list[dict[str, object]] = []
        self.full = False
        self.live: set[str] = set()  # artifacts read from a source in this call
        self.left_out: set[str] = set()  # artifacts the cap kept out of this trail
        self.followed: dict[tuple[str, str, str], Artifact | None] = {}  # links this call

    def _freshness(self, current: artifacts.Current | None) -> str:
        if current is None:
            return "unknown"
        fetched = _parse(current.fetched_at)
        if fetched is None:
            return "unknown"
        return "fresh" if self.sources.services.now() - fetched < FRESH_FOR else "stale"

    def load(self, ref: SourceRef, hop: int = MAX_HOPS) -> Artifact | None:
        """An artifact as the registry last saw it, without calling the source;
        ``None`` once the artifact cap is reached.

        ``hop`` is its distance from the work's identifiers: 1 for an artifact that
        carries one, ``MAX_HOPS`` for one only linked to, so a reload never lets the
        expansion go further out than the first resolution did."""
        if ref.source_ref_id in self.items:
            return self.items[ref.source_ref_id]
        current = artifacts.latest(self.conn, self.scope, ref.source_ref_id)
        state = current.facts.get("state") if current else None
        when = self._when(ref.provider, ref.kind, state if isinstance(state, dict) else {})
        if not self._admit(ref.source_ref_id, ref.kind, when):
            return None
        status = artifacts.fetch_status(self.conn, self.scope, ref.source_ref_id) or "ok"
        freshness = self._freshness(current)
        if status == "unavailable":
            # The last read failed in an outage: unknown until a good read (§11.1).
            status, freshness = "ok", "unknown"
        kept = current.facts.get("links") if current else None
        links = tuple(u for u in kept if isinstance(u, str)) if isinstance(kept, list) else ()
        item = Artifact(
            ref=ref, actor_id=ref.provider, status=status, current=current,
            freshness=freshness, hop=hop, links=links, when=when,
        )  # fmt: skip
        self.items[item.id] = item
        return item

    def _when(self, actor_id: str, kind: str, state: dict[str, object]) -> str:
        actor = self.sources.services.registry.actor(actor_id)
        field_name = actor.manifest.times.get(kind) if actor else None
        value = state.get(field_name) if field_name else None
        return value if isinstance(value, str) else ""

    def _admit(self, ref_id: str, kind: str, when: str) -> bool:
        """Whether the artifact may join the trail under the cap, making room if it can.

        At most MAX_ARTIFACTS, of which comments take at most MAX_COMMENTS: a newer
        comment replaces the oldest, and any other artifact (a linked pull request) may
        replace the oldest comment while more than MIN_COMMENTS remain. What is kept
        out is counted and the trail says so."""
        if ref_id in self.items:
            return True
        comments = [i for i in self.items.values() if i.ref.kind == "comment"]
        oldest = min(comments, key=lambda i: (i.when, i.id), default=None)
        if kind == "comment":
            if len(comments) < min(MAX_COMMENTS, MAX_ARTIFACTS) and len(self.items) < (
                MAX_ARTIFACTS
            ):
                return True
            if oldest is not None and (oldest.when, oldest.id) < (when, ref_id):
                self._evict(oldest)
                return True
        else:
            if len(self.items) < MAX_ARTIFACTS:
                return True
            if oldest is not None and len(comments) > MIN_COMMENTS:
                self._evict(oldest)
                return True
        self.full = True
        self.left_out.add(ref_id)
        return False

    def cap_note(self) -> dict[str, object] | None:
        """The missing entry that says the artifact cap kept something out, if it did."""
        if not self.left_out:
            return None
        return {
            "expected": f"{len(self.left_out)} more artifact(s)",
            "reason": CAP_REASON,
        }

    def _evict(self, item: Artifact) -> None:
        del self.items[item.id]
        self.live.discard(item.id)
        self.left_out.add(item.id)
        self.full = True
        # The evicted artifact's source is the one whose evidence the trail now lacks.
        self.sources.mark(item.actor_id, "partial", "artifact_limit")

    def _kept_links(self, obj: SourceObject) -> list[str]:
        """The links in the object that an enabled actor recognises: kept with its
        observation so a later call can follow them without reading the object again."""
        kept: list[str] = []
        for url in obj.links:
            if url not in kept and parse_link(self.sources, url) is not None:
                kept.append(url)
            if len(kept) >= MAX_KEPT_LINKS:
                break
        return sorted(kept)

    def observe(self, obj: SourceObject, hop: int) -> Artifact | None:
        """Register a live object; ``None`` once the artifact cap is reached."""
        actor = self.sources.actor(obj.actor_id)
        if actor is None:
            return None
        ref, _ = repository.upsert_source_ref(
            self.conn,
            self.scope,
            provider=actor.id,
            account_boundary=self.sources.account(actor.id),
            native_id=obj.native_id,
            kind=obj.kind,
            url=obj.link or None,
        )
        when = self._when(actor.id, obj.kind, dict(obj.state))
        if not self._admit(ref.source_ref_id, obj.kind, when):
            # Evidence this source returned is being dropped: its answer is not complete.
            self.sources.mark(actor.id, "partial", "artifact_limit")
            return None
        declared = actor.manifest.objects.get(obj.kind, ())
        stage, named = self._stage_of(obj)
        facts: dict[str, object] = {
            "state": {k: _plain(v) for k, v in obj.state.items() if k in declared},
            "identifiers": sorted({i.lower() for i in obj.identifiers}),
            "container": obj.container,
            "stage": stage,
            "named": [list(pair) for pair in named],
            "links": self._kept_links(obj),
        }
        connection = self.sources.connections.get(actor.id)
        artifacts.record_observation(
            self.conn,
            self.scope,
            source_ref_id=ref.source_ref_id,
            kind=obj.kind,
            title=_title(obj.title),
            location=obj.link or None,
            facts=facts,
            body=obj.text,
            connection_id=connection.connection_id if connection else None,
            now=_now_iso(self.sources.services.now()),
        )
        current = artifacts.latest(self.conn, self.scope, ref.source_ref_id)
        previous = self.items.get(ref.source_ref_id)
        item = Artifact(
            ref=ref,
            actor_id=actor.id,
            status="ok",
            freshness="fresh",
            current=current,
            hop=min(hop, previous.hop) if previous else hop,
            links=obj.links,
            when=when,
        )
        self.items[item.id] = item
        self.live.add(item.id)
        self.left_out.discard(item.id)
        return item

    def _stage_of(self, obj: SourceObject) -> tuple[str | None, list[tuple[str, str]]]:
        """The trail stage and the identifiers a pack's stage rule reads in the object's
        header: its title, or the first line of its text when it has no title (a
        comment). Only the stage and the identifiers are kept, never the text."""
        header = obj.title or (obj.text.strip().splitlines() or [""])[0]
        header = _title(header)
        for rule in _stage_rules(self.sources):
            match = rule.title.search(header)
            if match:
                named = [(k, v.lower()) for k, v in match.groupdict().items() if v]
                return rule.stage, sorted(named)
        actor = self.sources.services.registry.actor(obj.actor_id)
        return (actor.manifest.stages.get(obj.kind) if actor else None), []

    def failed(self, item: Artifact, reason: str) -> None:
        now = _now_iso(self.sources.services.now())
        if reason in ("not_found", "inaccessible"):
            artifacts.record_fetch_failure(self.conn, self.scope, item.id, reason, now=now)
            item.status = reason
        else:
            # An outage: never reported as absent (§11.1), and kept until a good read so
            # a later call does not take the last good read as fresh.
            artifacts.record_fetch_failure(self.conn, self.scope, item.id, "unavailable", now=now)
            item.freshness = "unknown"

    def contains(self, item: Artifact, value: str) -> bool:
        return value in item.identifiers or value in item.title.lower()

    def stage(self, item: Artifact) -> str | None:
        stage = item.current.facts.get("stage") if item.current else None
        if isinstance(stage, str):
            return stage
        actor = self.sources.services.registry.actor(item.actor_id)
        return actor.manifest.stages.get(item.ref.kind) if actor else None

    def title_identifiers(self, item: Artifact) -> list[tuple[str, str]]:
        """``(kind, value)`` pairs a stage rule read in the header, such as the
        response UUID in a findings line."""
        named = item.current.facts.get("named") if item.current else None
        if not isinstance(named, list):
            return []
        return [
            (p[0], p[1])
            for p in named
            if isinstance(p, list) and len(p) == 2 and all(isinstance(x, str) for x in p)
        ]

    # -- expansion ---------------------------------------------------------------

    def expand(self, item: Artifact) -> None:
        """Fetch what the item links to, inside the pack, one hop further out."""
        if item.hop >= MAX_HOPS:
            return
        for url in item.links:
            target = parse_link(self.sources, url)
            if target is None:
                continue  # a host no manifest recognises: never fetched (AT-D11)
            actor = self.sources.actor(target.actor_id)
            if actor is None or target.native_id is None:
                self._missing_link(target, "no reader for this link in this version")
                continue
            key = (actor.id, target.kind, target.native_id)
            if key in self.followed:
                # Read once a call, however many comments link to it.
                linked = self.followed[key]
            else:
                if not self.sources.time_left():
                    self.sources.mark(actor.id, "partial", "deadline")
                    return
                linked = self._follow(actor, target, url, item.hop + 1)
                self.followed[key] = linked
            if linked is None or linked.id not in self.items:
                continue
            if linked.id == item.id or item.current is None:
                continue
            evidence = [item.current.obs_id]
            if linked.current is not None:
                evidence.append(linked.current.obs_id)
            artifacts.relate(
                self.conn,
                self.scope,
                from_ref=item.id,
                to_ref=linked.id,
                type="links_to",
                verification="verified",
                evidence=evidence,
            )

    def _follow(self, actor: Actor, target: LinkTarget, url: str, hop: int) -> Artifact | None:
        """Read one linked object; ``None`` when there is nothing to relate to."""
        native_id = target.native_id or ""
        known = self._known(actor.id, native_id)
        result = self.sources.fetch(actor, target.kind, native_id, url)
        if isinstance(result, SourceObject):
            return self.observe(result, hop)
        if result == "outside_pack":
            entry = {"provider": actor.id, "kind": target.kind, "url": url}
            if entry not in self.outside:
                self.outside.append(entry)
            return None
        if result == "not_connected":
            self._missing_link(target, "source not connected")
            return None
        if known is not None:
            linked = self.load(known, hop)
            if linked is not None:
                self.failed(linked, result)
            return linked
        if result in ("not_found", "inaccessible"):
            self._missing_link(target, f"linked object {result.replace('_', ' ')}")
        return None

    def _known(self, actor_id: str, native_id: str) -> SourceRef | None:
        for ref_id in artifacts.source_refs_by_native_id(
            self.conn, self.scope, actor_id, native_id
        ):
            ref = repository.get_source_ref(self.conn, self.scope, ref_id)
            if ref is not None:
                return ref
        return None

    def _missing_link(self, target: LinkTarget, reason: str) -> None:
        actor = self.sources.services.registry.actor(target.actor_id)
        name = actor.manifest.name if actor else target.actor_id
        entry = {"expected": f"{name} {target.kind}", "reason": reason, "url": target.url}
        if entry not in self.missing:
            self.missing.append(entry)


# --- reading text for a packet --------------------------------------------------------

TEXT_SECONDS = 8.0  # the deadline for reading the few bodies a packet quotes


def next_action_rules(
    conn: sqlite3.Connection, scope: TenantScope, services: Services
) -> list[NextActionRule]:
    """The handoff conventions of the tenant's enabled packs that state one."""
    rules = []
    for pack_id in store.enabled_packs(conn, scope):
        pack = services.registry.pack(pack_id)
        if pack is not None and pack.next_action is not None:
            rules.append(pack.next_action)
    return rules


def read_texts(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    artifact_ids: Iterable[str],
) -> dict[str, str | None]:
    """The current text of each artifact, read live from its source now, or ``None``
    where it could not be read. The text is held for this call only: nothing is
    observed, recorded or journaled here (decision D12)."""
    texts: dict[str, str | None] = {}
    with _Sources(conn, scope, services, seconds=TEXT_SECONDS) as sources:
        for artifact_id in artifact_ids:
            ref = repository.get_source_ref(conn, scope, artifact_id)
            actor = sources.actor(ref.provider) if ref is not None else None
            if ref is None or actor is None:
                texts[artifact_id] = None
                continue
            result = sources.fetch(actor, ref.kind, ref.native_id, ref.url)
            texts[artifact_id] = result.text if isinstance(result, SourceObject) else None
    return texts


# --- find_work --------------------------------------------------------------------------


@dataclass(slots=True)
class _Candidate:
    work: repository.WorkItem
    rank: int
    match: str
    confidence: str
    evidence: list[dict[str, object]] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)  # source refs already counted
    by_link: dict[tuple[object, ...], dict[str, object]] = field(default_factory=dict)

    def cite(self, entry: dict[str, object], link: tuple[object, ...]) -> None:
        """Count ``entry`` under the evidence for what its link opens: one entry each.

        ``link`` names the object a link opens, so two spellings of one task's link
        count once. Todoist has no link to a comment, so each comment that carries an
        identifier points at its task; listed one by one they repeat that task. The
        entry names the object the link is for when that object matched too (a task
        over its comments), and ``matched_in`` counts the matches by kind. A link that
        matched in more than one way (its own URL, a UUID in a comment) is still one
        entry, under the first way it matched, which is the strongest.
        """
        ref_id = str(entry["source_ref_id"])
        if ref_id in self.seen:
            return
        key = link
        existing = self.by_link.get(key)
        if existing is None:
            if len(self.evidence) >= MAX_EVIDENCE:
                return
            existing = dict(entry, matched_in={})
            self.by_link[key] = existing
            self.evidence.append(existing)
        self.seen.add(ref_id)
        kind = str(entry["kind"])
        counts = existing["matched_in"]
        tally = dict(counts) if isinstance(counts, dict) else {}
        tally[kind] = tally.get(kind, 0) + 1
        existing["matched_in"] = dict(sorted(tally.items()))
        if existing["kind"] == "comment" and kind != "comment":
            existing.update(source_ref_id=ref_id, kind=kind, url=entry["url"])


MAX_EVIDENCE = 10  # links per candidate

_RANKS = {"exact_identifier": 0, "source_link": 1, "live_identifier": 2, "title_text": 3}


def _evidence(item: Artifact, matched_on: str) -> dict[str, object]:
    return {
        "source_ref_id": item.id,
        "provider": item.actor_id,
        "kind": item.ref.kind,
        "url": item.ref.url,
        "matched_on": matched_on,
    }


def _link_key(sources: _Sources, entry: dict[str, object]) -> tuple[object, ...]:
    """What an evidence link opens: the object its actor's link rule names, else the URL."""
    url = entry["url"]
    target = parse_link(sources, url) if isinstance(url, str) and url else None
    if target is not None and target.native_id is not None:
        return (target.actor_id, target.kind, target.native_id)
    return (entry["provider"], url or entry["source_ref_id"])


def _hit(obj: SourceObject, matched_on: str) -> dict[str, object]:
    return {
        "provider": obj.actor_id,
        "kind": obj.kind,
        "url": obj.link,
        "title": _title(obj.title),
        "matched_on": matched_on,
    }


def _register_from_hits(
    builder: _Builder, value: str, hits: list[Artifact]
) -> repository.WorkItem | None:
    """Register work for a UUID the sources hold but nobody seeded (design §7.1)."""
    kinds: dict[str, str] = {}
    title = ""
    for stage_wanted in ("brief", "findings", None):
        for item in hits:
            stage = builder.stage(item)
            if stage_wanted is not None and stage != stage_wanted:
                continue
            pairs = builder.title_identifiers(item)
            if any(v == value for _, v in pairs):
                kinds.update({k: v for k, v in pairs})
            if not title and item.title:
                title = item.title
    identifiers = [(k, v) for k, v in sorted(kinds.items())] or [("request_uuid", value)]
    if value not in {v for _, v in identifiers}:
        identifiers.append(("request_uuid", value))
    item, _created = repository.register_observed_work(
        builder.conn, builder.scope, title=title, identifiers=identifiers
    )
    return item


def find_work(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    query: str,
    limit: int = 5,
) -> dict[str, object]:
    candidates: dict[str, _Candidate] = {}
    unregistered: list[dict[str, object]] = []
    tried: set[str] = set()

    def add(work: repository.WorkItem, how: str, evidence: Iterable[dict[str, object]] = ()):
        rank = _RANKS[how]
        match = "exact_identifier" if how == "live_identifier" else how
        confidence = "candidate" if how == "title_text" else "verified"
        found = candidates.get(work.work_id)
        if found is None or rank < found.rank:
            found = _Candidate(
                work,
                rank,
                match,
                confidence,
                found.evidence if found else [],
                found.seen if found else set(),
                found.by_link if found else {},
            )
            candidates[work.work_id] = found
        for entry in evidence:
            found.cite(entry, _link_key(sources, entry))

    with _Sources(conn, scope, services) as sources:
        how = route(sources, query)
        builder = _Builder(sources)

        # Registered work first: exact identifiers, then links to attached sources.
        for value in how.uuids:
            for work in repository.find_work_by_identifier(conn, scope, value):
                add(work, "exact_identifier")
        for target in how.links:
            if target.native_id is None:
                continue
            for ref_id in artifacts.source_refs_by_native_id(
                conn, scope, target.actor_id, target.native_id
            ):
                ref = repository.get_source_ref(conn, scope, ref_id)
                for work_id in artifacts.works_for_source(conn, scope, ref_id):
                    work = repository.get_work(conn, scope, work_id)
                    if work is None or ref is None:
                        continue
                    loaded = builder.load(ref)
                    evidence = [_evidence(loaded, "source_link")] if loaded else []
                    add(work, "source_link", evidence)

        # Live search on each identifier, routed to the actors that can search for it.
        for value in how.uuids:
            hits: list[Artifact] = []
            for actor in sources.actors():
                search = actor.manifest.search
                if search is None or not set(search.identifiers) & set(UUID_KINDS):
                    continue
                tried.add(actor.id)
                for obj in sources.search(actor, value):
                    if not _carries(obj, value):
                        continue  # a loose hit is not evidence and is not recorded (AT-D1)
                    item = builder.observe(obj, 1)
                    if item is not None:
                        hits.append(item)
            works = repository.find_work_by_identifier(conn, scope, value)
            if not works and hits:
                registered = _register_from_hits(builder, value, hits)
                works = [registered] if registered else []
            for work in works:
                for item in hits:
                    if item.current is not None:
                        artifacts.attach(
                            conn,
                            scope,
                            work_id=work.work_id,
                            source_ref_id=item.id,
                            obs_id=item.current.obs_id,
                        )
                    # A findings header pairs this UUID with the response UUID; that
                    # belongs to the work too, when exactly one work holds this UUID.
                    if len(works) == 1 and item.current is not None:
                        pairs = builder.title_identifiers(item)
                        if any(v == value for _, v in pairs):
                            for kind, other in pairs:
                                if other != value:
                                    repository.add_observed_identifier(
                                        conn, scope, work.work_id, kind, other
                                    )
                add(work, "live_identifier", [_evidence(i, "request_uuid") for i in hits])

        # A link not attached to any work yet: read it, and show it as a hit.
        for target in how.links:
            actor = sources.actor(target.actor_id)
            if actor is None or target.native_id is None:
                continue
            tried.add(actor.id)
            result = sources.fetch(actor, target.kind, target.native_id, target.url)
            if not isinstance(result, SourceObject):
                continue
            item = builder.observe(result, 1)
            if item is not None and not artifacts.works_for_source(conn, scope, item.id):
                unregistered.append(_hit(result, "source_link"))

        for actor_id, kind, value in how.native:
            actor = sources.actor(actor_id)
            if actor is None:
                continue
            tried.add(actor_id)
            result = sources.fetch(actor, kind, value, None)
            if isinstance(result, SourceObject):
                item = builder.observe(result, 1)
                attached = artifacts.works_for_source(conn, scope, item.id) if item else []
                for work_id in attached:
                    work = repository.get_work(conn, scope, work_id)
                    if work is not None and item is not None:
                        add(work, "source_link", [_evidence(item, "native_id")])
                if not attached:
                    unregistered.append(_hit(result, "native_id"))

        # Free text: titles of registered work (candidates only), and live text hits.
        if how.free_text:
            for work_id, _title_text in artifacts.works_by_title(
                conn, scope, how.free_text, MAX_LIMIT
            ):
                work = repository.get_work(conn, scope, work_id)
                if work is not None:
                    add(work, "title_text")
            for actor in sources.actors():
                if actor.manifest.search is None or not actor.manifest.search.free_text:
                    continue
                tried.add(actor.id)
                for obj in sources.search(actor, how.free_text):
                    # A text hit is not evidence: it is shown, never recorded or attached.
                    unregistered.append(_hit(obj, "free_text"))

        # Hits on identifiers that no work holds (no seeding needed to see them).
        for value in how.uuids:
            for item in builder.items.values():
                if builder.contains(item, value) and not artifacts.works_for_source(
                    conn, scope, item.id
                ):
                    entry = {
                        "provider": item.actor_id,
                        "kind": item.ref.kind,
                        "url": item.ref.url,
                        "title": item.title,
                        "matched_on": "request_uuid",
                    }
                    if entry not in unregistered:
                        unregistered.append(entry)

        # Hits cut to the limit: each source whose hit was dropped answered only in part.
        for dropped in unregistered[MAX_LIMIT:]:
            sources.mark(str(dropped["provider"]), "partial", "result_limit")

        ranked = sorted(candidates.values(), key=lambda c: (c.rank, c.work.created_at))
        top = [c for c in ranked if ranked and c.rank == ranked[0].rank]
        ambiguous = len(top) >= 2
        result_sources = {a: sources.status.get(a, "ok") for a in sorted(tried)}
        result_reasons = {
            a: why for a, st in result_sources.items() if (why := sources.reason(a, st))
        }
        if not ranked or ambiguous:
            artifacts.record_miss(
                conn,
                scope,
                reason="ambiguous" if ambiguous else "no_candidate",
                query=query,
                matched_patterns=how.patterns,
                actors_tried=sorted(tried),
                result_counts={
                    "candidates": len(ranked),
                    "unregistered_hits": len(unregistered),
                },
            )
        return {
            "candidates": [
                {
                    "work_id": c.work.work_id,
                    "title": c.work.title,
                    "match": c.match,
                    "evidence": c.evidence,
                    "confidence": c.confidence,
                }
                for c in ranked[:limit]
            ],
            "unregistered_hits": unregistered[:MAX_LIMIT],
            "sources": result_sources,
            "source_reasons": result_reasons,
            "ambiguous": ambiguous,
        }


# --- get_work_trail ---------------------------------------------------------------------


def _decisive(actor: Actor | None, kind: str) -> set[str]:
    """State fields a manifest rule decides on for this kind: where duplicates conflict."""
    if actor is None:
        return set()
    return {f for rule in actor.manifest.interventions if rule.object == kind for f, _ in rule.when}


def _norm(title: str) -> str:
    return " ".join(title.casefold().split())


def _duplicates(builder: _Builder) -> None:
    items = sorted(
        (i for i in builder.items.values() if i.status == "ok" and i.current and i.title),
        key=lambda i: i.id,
    )
    for n, a in enumerate(items):
        for b in items[n + 1 :]:
            if (a.actor_id, a.ref.kind) != (b.actor_id, b.ref.kind):
                continue
            ratio = difflib.SequenceMatcher(None, _norm(a.title), _norm(b.title)).ratio()
            if ratio < DUPLICATE_RATIO:
                continue
            fields = _decisive(builder.sources.services.registry.actor(a.actor_id), a.ref.kind)
            differ = any(a.state.get(f) != b.state.get(f) for f in fields)
            artifacts.relate(
                builder.conn,
                builder.scope,
                from_ref=a.id,
                to_ref=b.id,
                type="duplicate_candidate",
                verification="conflicting" if differ else "candidate",
                evidence=[a.current.obs_id, b.current.obs_id],  # type: ignore[union-attr]
            )


def _matches(rule_value: object, actual: object, owner: str | None) -> bool:
    if rule_value == "owner":
        return owner is not None and actual == owner
    return actual == rule_value


def work_trail(
    conn: sqlite3.Connection,
    scope: TenantScope,
    services: Services,
    work_id: str,
    refresh: str = "if_stale",
) -> dict[str, object] | None:
    """The work item's trail, or ``None`` if it is absent or another tenant's."""
    work = repository.get_work(conn, scope, work_id)
    if work is None:
        return None
    with _Sources(conn, scope, services) as sources:
        builder = _Builder(sources)
        values = {v for _, v in repository.list_identifiers(conn, scope, work_id)}
        for ref in repository.list_work_sources(conn, scope, work_id):
            item = builder.load(ref)
            if item is not None and any(builder.contains(item, v) for v in values):
                item.hop = 1
        known = list(builder.items.values())
        # The trail is fresh only if it was resolved live recently, not merely if its
        # artifacts were read recently (find_work reads them without resolving links).
        last = artifacts.last_resolution(conn, scope, work_id)
        resolved_at = _parse(last.resolved_at) if last else None
        resolved = resolved_at is not None and services.now() - resolved_at < FRESH_FOR
        live = refresh == "always" or (
            refresh == "if_stale"
            and (not known or not resolved or any(i.freshness != "fresh" for i in known))
        )
        if live:
            _refresh(builder, work)
            cap = builder.cap_note()
            if cap:
                # Kept with the resolution: a cached trail lacks the items it left out,
                # so it must still say why.
                builder.missing.append(cap)
        elif last is not None:
            # Served from the registry: keep what the last resolution left open.
            for entry in last.missing:
                if entry not in builder.missing:
                    builder.missing.append(entry)
            for entry in last.outside:
                if entry not in builder.outside:
                    builder.outside.append(entry)
        identifiers = repository.list_identifiers(conn, scope, work_id)
        values = {v for _, v in identifiers}

        # Relate: everything that carries the work's identifier mentions the anchor.
        stages = {i.id: builder.stage(i) for i in builder.items.values()}
        carriers = [
            i for i in builder.items.values() if any(builder.contains(i, v) for v in values)
        ]
        carriers.sort(key=lambda i: (stages[i.id] != "brief", i.ref.first_seen_at, i.id))
        if live and carriers:
            anchor = carriers[0]
            for item in carriers[1:]:
                if anchor.current and item.current:
                    artifacts.relate(
                        conn,
                        scope,
                        from_ref=item.id,
                        to_ref=anchor.id,
                        type="mentions_identifier",
                        verification="verified",
                        evidence=[item.current.obs_id, anchor.current.obs_id],
                    )
        if live:
            _duplicates(builder)

        prior = True if live else (last is not None and last.complete)
        trail = _trail(builder, work, identifiers, stages, refresh, prior)
        if live:
            artifacts.record_resolution(
                conn, scope, work_id=work_id, complete=bool(trail["complete"]),
                missing=builder.missing, outside=builder.outside,
                now=_now_iso(services.now()),
            )  # fmt: skip
        return trail


def _refresh(builder: _Builder, work: repository.WorkItem) -> None:
    sources, conn, scope = builder.sources, builder.conn, builder.scope
    searched: set[str] = set()
    queue = [v for _, v in repository.list_identifiers(conn, scope, work.work_id)]
    while queue:
        value = queue.pop(0)
        if value in searched:
            continue
        searched.add(value)
        for actor in sources.actors():
            search = actor.manifest.search
            if search is None or not set(search.identifiers) & set(UUID_KINDS):
                continue
            for obj in sources.search(actor, value):
                if not _carries(obj, value):
                    continue  # a loose hit is not evidence and is not recorded (AT-D1)
                item = builder.observe(obj, 1)
                if item is None or item.current is None:
                    continue
                artifacts.attach(
                    conn, scope, work_id=work.work_id, source_ref_id=item.id,
                    obs_id=item.current.obs_id,
                )  # fmt: skip
                # A findings title names the response UUID: it belongs to this work.
                pairs = builder.title_identifiers(item)
                if any(v == value for _, v in pairs):
                    for kind, other in pairs:
                        if other != value and repository.add_observed_identifier(
                            conn, scope, work.work_id, kind, other
                        ):
                            queue.append(other)

    # Re-read what is attached but was not found again by search this time.
    for item in list(builder.items.values()):
        if item.id in builder.live:
            continue
        actor = sources.actor(item.actor_id)
        if actor is None:
            continue
        result = sources.fetch(actor, item.ref.kind, item.ref.native_id, item.ref.url)
        if isinstance(result, SourceObject):
            builder.observe(result, item.hop)
        elif result == "outside_pack":
            builder.failed(item, "inaccessible")
        else:
            builder.failed(item, result if result != "not_connected" else "unknown")

    # Nearest first, and newest first within a hop, so the newest handoff's links are
    # followed before the deadline, not the oldest's.
    ordered = sorted(builder.items.values(), key=lambda i: i.id)
    ordered.sort(key=lambda i: i.when, reverse=True)
    ordered.sort(key=lambda i: i.hop)
    for item in ordered:
        if item.id in builder.items and item.hop < MAX_HOPS and item.status == "ok":
            builder.expand(item)
    # What the work's own artifacts link to is part of its trail (verified links_to).
    for linked in builder.items.values():
        if linked.current is not None and linked.hop > 1:
            artifacts.attach(
                conn, scope, work_id=work.work_id, source_ref_id=linked.id,
                obs_id=linked.current.obs_id,
            )  # fmt: skip


CAP_REASON = (
    f"over the artifact limit of {MAX_ARTIFACTS}: the newest comments and the linked items "
    "were kept"
)


def _is_cap_note(entry: dict[str, object]) -> bool:
    return entry.get("reason") == CAP_REASON


def _trail(
    builder: _Builder,
    work: repository.WorkItem,
    identifiers: list[tuple[str, str]],
    stages: dict[str, str | None],
    refresh: str,
    prior_complete: bool = True,
) -> dict[str, object]:
    sources, conn, scope = builder.sources, builder.conn, builder.scope
    registry = sources.services.registry
    items = sorted(builder.items.values(), key=lambda i: (i.ref.first_seen_at, i.id))
    for item in items:
        stages.setdefault(item.id, builder.stage(item))

    out_artifacts: list[dict[str, object]] = []
    for item in items:
        current = item.current
        entry: dict[str, object] = {
            "artifact_id": item.id,
            "provider": item.actor_id,
            "kind": item.ref.kind,
            "native_id": item.ref.native_id,
            "url": (current.location if current and current.location else item.ref.url),
            "title": item.title,
            "stage": stages.get(item.id),
            "current": {
                "status": item.status,
                "state": item.state,
                "observed_at": current.observed_at if current else None,
                "fetched_at": current.fetched_at if current else None,
            },
            "version": {
                "version_id": current.version_id if current else None,
                "revision": None,
                "versions": artifacts.version_count(conn, scope, item.id),
            },
            "canonical": None,
            "freshness": item.freshness,
        }
        out_artifacts.append(entry)

    relationships = [
        {
            "relationship_id": r.rel_id,
            "from": r.from_ref,
            "to": r.to_ref,
            "type": r.type,
            "verification": r.verification,
            "evidence": list(r.evidence),
        }
        for r in artifacts.relationships_among(conn, scope, builder.items)
    ]

    by_stage: dict[str, list[str]] = {}
    for item in items:
        stage = stages.get(item.id)
        if stage:
            by_stage.setdefault(stage, []).append(item.id)
    out_stages = [{"stage": s, "artifacts": by_stage[s]} for s in STAGE_ORDER if s in by_stage]

    interventions: list[dict[str, object]] = []
    for item in items:
        actor = registry.actor(item.actor_id)
        if actor is None or item.status != "ok" or item.current is None:
            continue
        state = item.state
        owner = sources.owner(item.actor_id)
        for rule in actor.manifest.interventions:
            if rule.object != item.ref.kind:
                continue
            if all(_matches(value, state.get(f), owner) for f, value in rule.when):
                interventions.append(
                    {
                        "kind": rule.kind,
                        "summary": (
                            f"{actor.manifest.name} {item.ref.kind} “{item.title[:100]}” needs you"
                        ),
                        "artifact_id": item.id,
                        "facts": {f: state.get(f) for f in rule.evidence},
                        "evidence": [item.current.obs_id],
                        "actor": "owner",
                    }
                )

    missing = list(builder.missing)
    cap = builder.cap_note()
    if cap and not any(_is_cap_note(m) for m in missing):
        missing.append(cap)
    # A deleted object keeps its stage in the trail, but does not count as present.
    present = {stages.get(i.id) for i in items if i.status != "not_found"}
    if "brief" in present and "findings" not in present:
        briefs = [i for i in items if stages.get(i.id) == "brief" and i.current]
        interventions.append(
            {
                "kind": "missing_deliverable",
                "summary": "The brief has no findings in the connected sources yet",
                "artifact_id": briefs[0].id if briefs else None,
                "facts": {},
                "evidence": [i.current.obs_id for i in briefs if i.current],
                "actor": "owner",
            }
        )
        missing.append(
            {"expected": "findings for the brief", "reason": "not found in any connected source"}
        )

    source_status: dict[str, str] = {}
    source_reasons: dict[str, str] = {}
    for actor in sources.actors():
        status = (
            sources.static_status(actor)
            if refresh == "never"
            else sources.status.get(actor.id, sources.static_status(actor))
        )
        source_status[actor.id] = status
        why = sources.reason(actor.id, status) if refresh != "never" else None
        if why:
            source_reasons[actor.id] = why
        if actor.adapter is not None and status in ("needs_reauth", "not_configured"):
            interventions.append(
                {
                    "kind": "reconnect_source",
                    "summary": f"Connect {actor.manifest.name} so Bosworth can read it",
                    "artifact_id": None,
                    "facts": {"status": status},
                    "evidence": [],
                    "actor": "owner",
                }
            )
    for item in items:
        if item.freshness in ("stale", "unknown") and item.current is not None:
            interventions.append(
                {
                    "kind": "stale_source",
                    "summary": f"Bosworth could not read this {item.ref.kind} again just now",
                    "artifact_id": item.id,
                    "facts": {"fetched_at": item.current.fetched_at},
                    "evidence": [item.current.obs_id],
                    "actor": "owner",
                }
            )

    complete = (
        prior_complete
        and bool(items)
        and all(s == "ok" for s in source_status.values())
        and not missing
        and not builder.outside
        and not builder.full
        and all(i.status == "ok" and i.freshness == "fresh" for i in items)
    )
    return {
        "work_id": work.work_id,
        "title": work.title,
        "identifiers": [v for _, v in identifiers],
        "stages": out_stages,
        "artifacts": out_artifacts,
        "relationships": relationships,
        "assertions": [],
        "open_loops": [],
        "decisions": [],
        "interventions": interventions,
        "missing": missing,
        "outside_pack": builder.outside,
        "sources": source_status,
        "source_reasons": source_reasons,
        "complete": complete,
    }
