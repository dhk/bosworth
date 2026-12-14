"""Work packs: which actors a kind of work needs (design §12.1, decision D17).

A pack file names the actors a kind of work uses and the identifier conventions that
mark it. The allowlist *values* (a Todoist project ID, a Drive folder ID, the
repositories) are not in the file: they are per-tenant account values, set by the
operator when enabling the pack for a tenant and checked against each actor's
``allowlist.pattern``. Keeping them out of the repository also keeps one person's
account IDs out of a public file. The rule from §12.1 still holds: adapters never hold
an allowlist; they receive it from the enabled pack on every call.

Format (YAML, ``schema: 1``)::

    schema: 1
    id: agent-coordination           # [a-z][a-z0-9-]{1,47}
    name: Agent Coordination
    description: ...
    actors: [todoist, drive, github]
    identifiers:
      - {kind: request_uuid, pattern: '...'}
    stages:
      - {stage: brief, title: '^For [^|]{1,80} \\| (?P<request_uuid>...)'}
    next_action:                     # optional
      actor: '(?im)\\bnext actor:\\s*(?P<value>...)'
      action: '(?im)\\bnext action:\\s*(?P<value>...)'

``stages`` is the pack's naming convention: an artifact whose title matches ``title``
is in that stage, and each named group (``request_uuid``, ``response_uuid``) is the
identifier of that kind the title carries. That is how the resolver tells a brief
from its findings, and a request UUID from a response UUID, without naming a source.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from bosworth.actors.manifest import (
    IDENTIFIER_KINDS,
    SCHEMA_VERSION,
    STAGES,
    ManifestError,
    _Check,
    read_yaml,
)

PACK_ID = re.compile(r"^[a-z][a-z0-9-]{1,47}$")


@dataclass(frozen=True, slots=True)
class PackIdentifier:
    kind: str
    pattern: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class StageRule:
    stage: str
    title: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class NextActionRule:
    """How the pack's handoff comments name who acts next and what they do. Each
    pattern's ``value`` group is the text quoted into a packet (decision D11: rules,
    no model)."""

    actor: re.Pattern[str]
    action: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class WorkPack:
    id: str
    name: str
    description: str
    actors: tuple[str, ...]
    identifiers: tuple[PackIdentifier, ...]
    stages: tuple[StageRule, ...]
    next_action: NextActionRule | None = None


def parse_pack(data: Any, source: str = "pack") -> WorkPack:
    c = _Check()
    top = c.mapping(
        data,
        "pack",
        required={"schema", "id", "name", "description", "actors"},
        optional={"identifiers", "stages", "next_action"},
    )
    if top.get("schema") != SCHEMA_VERSION:
        c.add(f"schema must be {SCHEMA_VERSION}")
    pack_id = c.name(top.get("id"), "id", PACK_ID)
    actors = c.names(top.get("actors"), "actors")
    identifiers: list[PackIdentifier] = []
    for i, rule in enumerate(c.items(top.get("identifiers"), "identifiers")):
        where = f"identifiers[{i}]"
        body = c.mapping(rule, where, {"kind", "pattern"}, set())
        identifiers.append(
            PackIdentifier(
                c.choice(body.get("kind"), f"{where}.kind", IDENTIFIER_KINDS),
                c.regex(body.get("pattern"), f"{where}.pattern"),
            )
        )
    stages: list[StageRule] = []
    for i, rule in enumerate(c.items(top.get("stages"), "stages")):
        where = f"stages[{i}]"
        body = c.mapping(rule, where, {"stage", "title"}, set())
        title = c.regex(body.get("title"), f"{where}.title")
        for group in sorted(set(title.groupindex) - IDENTIFIER_KINDS):
            c.add(f"{where}.title names group {group}, which is not an identifier kind")
        stages.append(StageRule(c.choice(body.get("stage"), f"{where}.stage", STAGES), title))
    next_action: NextActionRule | None = None
    if "next_action" in top:
        body = c.mapping(top["next_action"], "next_action", {"actor", "action"}, set())
        patterns = {}
        for key in ("actor", "action"):
            pattern = c.regex(body.get(key), f"next_action.{key}")
            if "value" not in pattern.groupindex:
                c.add(f"next_action.{key} must have a group named value")
            patterns[key] = pattern
        next_action = NextActionRule(patterns["actor"], patterns["action"])
    pack = WorkPack(
        id=pack_id,
        name=c.text(top.get("name"), "name", 80),
        description=c.text(top.get("description"), "description"),
        actors=actors,
        identifiers=tuple(identifiers),
        stages=tuple(stages),
        next_action=next_action,
    )
    if c.problems:
        raise ManifestError(source, c.problems)
    return pack


def load_pack(path: Path) -> WorkPack:
    try:
        data = read_yaml(path)
    except yaml.YAMLError as exc:
        raise ManifestError(path.name, [f"not valid YAML ({exc.__class__.__name__})"]) from None
    pack = parse_pack(data, path.name)
    if path.stem != pack.id:
        raise ManifestError(path.name, [f"file name must be {pack.id}.yaml"])
    return pack
