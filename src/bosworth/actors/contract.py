"""What an adapter is given and what it must return (design §12).

An adapter is one module, ``bosworth.adapters.<actor_id>``, exposing ``ADAPTER``. It
gets an ``AdapterContext`` on every call: the tenant, its own credential as a
``Secret``, an ``EgressClient`` bound to its manifest's hosts, and the allowlist of
the tenant's enabled pack. It holds no allowlist, no credential and no host of its own.

Operations map to methods of the same name:

* ``check(ctx) -> CheckResult``: a cheap authenticated call (connection status).
* ``search(ctx, text, *, limit) -> SearchResult``: objects inside the pack whose text
  contains ``text`` (an identifier such as a request UUID, or free text).
* ``fetch(ctx, kind, native_id, *, link=None) -> SourceObject``: one object by its
  native ID, or ``OutsidePack`` if it lies outside the tenant's enabled pack.

Results carry typed state, extracted identifiers and the raw links found in the
manifest's ``links_out`` fields. An adapter never fetches a link it finds: the
resolver (PR 7) parses links into native IDs and asks the owning actor to fetch them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from bosworth.actors.egress import EgressClient
from bosworth.vault import Secret

CHECK_OUTCOMES: frozenset[str] = frozenset({"ok", "unauthorized", "unreachable"})
# ``http_error``: an HTTP error status; ``rate_limited``: the source said slow down;
# ``unexpected``: it answered, but not as that source answers.
SOURCE_ERRORS: frozenset[str] = frozenset(
    {"unauthorized", "not_found", "rate_limited", "http_error", "unexpected"}
)


class OutsidePack(Exception):
    """An object outside the tenant's enabled pack. Reported as ``outside_pack``."""

    def __init__(self, actor_id: str, kind: str, link: str | None = None) -> None:
        self.actor_id = actor_id
        self.kind = kind
        self.link = link
        super().__init__(f"outside_pack: {actor_id} {kind}")


class SourceError(Exception):
    """The source answered, but not with the object. ``reason`` is one of SOURCE_ERRORS.

    The message names the reason only, never a URL, an ID or response text.
    """

    def __init__(self, reason: str) -> None:
        if reason not in SOURCE_ERRORS:
            raise ValueError(f"source error must be one of {sorted(SOURCE_ERRORS)}")
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class AdapterContext:
    tenant_id: str
    connection_id: str
    actor_id: str
    allowlist_kind: str
    allowlist: frozenset[str]
    credential: Secret = field(repr=False)
    http: EgressClient = field(repr=False)
    # What the adapter has read in this tool call, so a second search in the same call
    # (the work's response UUID after its request UUID) does not read it all again.
    # It lives as long as the context: one tool call, in memory, never stored.
    memo: dict[object, object] = field(default_factory=dict, repr=False, compare=False)

    def require_in_pack(self, value: str, *, link: str | None = None) -> str:
        """Return ``value`` if the enabled pack allows it, else raise ``OutsidePack``.

        Adapters call this before fetching any project, folder or repository, so the
        pack (not the adapter) decides where an actor may read (AT-D16).
        """
        if value not in self.allowlist:
            raise OutsidePack(self.actor_id, self.allowlist_kind, link)
        return value


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Result of a cheap authenticated call (design §6, credential lifecycle)."""

    outcome: str  # ok | unauthorized | unreachable
    account_boundary: str | None = None
    scopes: tuple[str, ...] = ()
    expires_at: str | None = None  # RFC 3339 UTC, when the credential expires

    def __post_init__(self) -> None:
        if self.outcome not in CHECK_OUTCOMES:
            raise ValueError(f"check outcome must be one of {sorted(CHECK_OUTCOMES)}")


@dataclass(frozen=True, slots=True)
class SourceObject:
    """One object read from a source, reduced to what the resolver needs (design §8).

    ``state`` holds only the fields the manifest declares for ``kind``. ``identifiers``
    are request/response UUIDs found in the object's text; ``links`` are the raw links
    found in its ``links_out`` fields, unfetched. ``text`` is the body, held for this
    request only so the assembler can quote short spans; it is never stored (§10).
    """

    actor_id: str
    kind: str
    native_id: str
    container: str
    title: str
    link: str
    state: Mapping[str, object]
    identifiers: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    text: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class SearchResult:
    """Objects found, and whether the search stopped early (deadline or limit).

    ``stopped_by`` names the egress failure that cut a partial search short
    (``rate_limited``, ``deadline`` and so on), so a caller can say why.
    """

    objects: tuple[SourceObject, ...]
    partial: bool = False
    stopped_by: str | None = None


@runtime_checkable
class Adapter(Protocol):
    actor_id: str
    egress_hosts: frozenset[str]

    def check(self, ctx: AdapterContext) -> CheckResult: ...


def adapter_methods(adapter: object) -> Mapping[str, bool]:
    """Which of the known operations the adapter implements as callables."""
    from bosworth.actors.manifest import KNOWN_OPERATIONS

    return {op: callable(getattr(adapter, op, None)) for op in KNOWN_OPERATIONS}
