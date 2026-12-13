"""What an adapter is given and what it must return (design §12).

An adapter is one module, ``bosworth.adapters.<actor_id>``, exposing ``ADAPTER``. It
gets an ``AdapterContext`` on every call: the tenant, its own credential as a
``Secret``, an ``EgressClient`` bound to its manifest's hosts, and the allowlist of
the tenant's enabled pack. It holds no allowlist, no credential and no host of its own.

Operations map to methods of the same name. PR 4 uses ``check`` only; ``search`` and
``fetch`` are declared now so the registry can refuse an adapter that lacks an
operation its manifest promises, and their result types arrive with the resolver
(PR 7).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from bosworth.actors.egress import EgressClient
from bosworth.vault import Secret

CHECK_OUTCOMES: frozenset[str] = frozenset({"ok", "unauthorized", "unreachable"})


class OutsidePack(Exception):
    """An object outside the tenant's enabled pack. Reported as ``outside_pack``."""

    def __init__(self, actor_id: str, kind: str, link: str | None = None) -> None:
        self.actor_id = actor_id
        self.kind = kind
        self.link = link
        super().__init__(f"outside_pack: {actor_id} {kind}")


@dataclass(frozen=True, slots=True)
class AdapterContext:
    tenant_id: str
    connection_id: str
    actor_id: str
    allowlist_kind: str
    allowlist: frozenset[str]
    credential: Secret = field(repr=False)
    http: EgressClient = field(repr=False)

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


@runtime_checkable
class Adapter(Protocol):
    actor_id: str
    egress_hosts: frozenset[str]

    def check(self, ctx: AdapterContext) -> CheckResult: ...


def adapter_methods(adapter: object) -> Mapping[str, bool]:
    """Which of the known operations the adapter implements as callables."""
    from bosworth.actors.manifest import KNOWN_OPERATIONS

    return {op: callable(getattr(adapter, op, None)) for op in KNOWN_OPERATIONS}
