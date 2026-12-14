"""Load and check every actor and pack at start-up (design §12, §12.1).

``load_registry`` reads the reviewed manifests and packs, finds each actor's adapter
and refuses to continue if anything is inconsistent:

* an invalid manifest or pack (``ManifestError`` lists every problem);
* a pack naming an actor with no manifest;
* an adapter whose ``actor_id`` differs from its manifest, which lacks an operation the
  manifest declares, or which says it contacts a host the manifest does not list.

An actor whose adapter module does not exist yet loads with ``adapter=None`` and lists
as ``unavailable``. Todoist (PR 6), GitHub (PR 8) and Drive (PR 9) all ship adapters;
a new actor's manifest can land before its adapter and stays honest the same way.

Adapters are found only as ``bosworth.adapters.<actor_id>``. Tests pass ``adapters``
directly instead, which is also how AT-D13 adds a fake fourth actor without touching
any core file.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from bosworth.actors.contract import adapter_methods
from bosworth.actors.manifest import ActorManifest, ManifestError, load_manifest
from bosworth.actors.pack import WorkPack, load_pack

MANIFEST_ROOT = Path(__file__).resolve().parent.parent / "manifests"
ADAPTER_PACKAGE = "bosworth.adapters"


@dataclass(frozen=True, slots=True)
class Actor:
    manifest: ActorManifest
    adapter: object | None

    @property
    def id(self) -> str:
        return self.manifest.id


@dataclass(frozen=True, slots=True)
class Registry:
    actors: Mapping[str, Actor]
    packs: Mapping[str, WorkPack]

    def actor(self, actor_id: str) -> Actor | None:
        return self.actors.get(actor_id)

    def pack(self, pack_id: str) -> WorkPack | None:
        return self.packs.get(pack_id)

    @property
    def egress_hosts(self) -> frozenset[str]:
        hosts: set[str] = set()
        for actor in self.actors.values():
            hosts |= actor.manifest.egress_hosts
        return frozenset(hosts)


def _discover(actor_id: str) -> object | None:
    name = f"{ADAPTER_PACKAGE}.{actor_id}"
    try:
        module = importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name == name:
            return None
        raise
    return getattr(module, "ADAPTER", None)


def _check_adapter(manifest: ActorManifest, adapter: object) -> list[str]:
    problems: list[str] = []
    if getattr(adapter, "actor_id", None) != manifest.id:
        problems.append("adapter actor_id does not match its manifest")
    methods = adapter_methods(adapter)
    for op in sorted(methods):
        if op in manifest.operations and not methods[op]:
            problems.append(f"adapter lacks the declared operation {op}")
        elif op not in manifest.operations and methods[op]:
            problems.append(f"adapter implements {op}, which its manifest does not declare")
    hosts = getattr(adapter, "egress_hosts", None)
    if not isinstance(hosts, frozenset | set | tuple | list):
        problems.append("adapter must declare egress_hosts")
    else:
        for host in sorted(set(hosts) - manifest.egress_hosts):
            problems.append(f"adapter contacts {host}, which its manifest does not list")
    return problems


def load_registry(
    root: Path = MANIFEST_ROOT,
    *,
    adapters: Mapping[str, object] | None = None,
    extra_manifests: tuple[ActorManifest, ...] = (),
) -> Registry:
    """Load ``root/actors/*.yaml`` and ``root/packs/*.yaml``; raise ``ManifestError``.

    ``adapters`` replaces discovery (tests). ``extra_manifests`` adds actors that are
    not files under ``root`` (tests only).
    """
    problems: list[str] = []
    manifests: dict[str, ActorManifest] = {}
    for path in sorted((root / "actors").glob("*.yaml")):
        try:
            manifest = load_manifest(path)
        except ManifestError as exc:
            problems += [f"{exc.source}: {p}" for p in exc.problems]
            continue
        manifests[manifest.id] = manifest
    for manifest in extra_manifests:
        if manifest.id in manifests:
            problems.append(f"actor {manifest.id} is defined twice")
        manifests[manifest.id] = manifest

    packs: dict[str, WorkPack] = {}
    for path in sorted((root / "packs").glob("*.yaml")):
        try:
            pack = load_pack(path)
        except ManifestError as exc:
            problems += [f"{exc.source}: {p}" for p in exc.problems]
            continue
        packs[pack.id] = pack
    for pack in packs.values():
        for actor_id in pack.actors:
            if actor_id not in manifests:
                problems.append(f"pack {pack.id} names actor {actor_id}, which has no manifest")

    actors: dict[str, Actor] = {}
    for actor_id, manifest in manifests.items():
        adapter = adapters.get(actor_id) if adapters is not None else _discover(actor_id)
        if adapter is not None:
            problems += [f"actor {actor_id}: {p}" for p in _check_adapter(manifest, adapter)]
        actors[actor_id] = Actor(manifest, adapter)

    if problems:
        raise ManifestError("registry", problems)
    return Registry(actors=actors, packs=packs)
