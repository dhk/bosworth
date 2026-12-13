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
    title_patterns: ['^For [^|]{1,80} \\| ']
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
class WorkPack:
    id: str
    name: str
    description: str
    actors: tuple[str, ...]
    identifiers: tuple[PackIdentifier, ...]
    title_patterns: tuple[re.Pattern[str], ...]


def parse_pack(data: Any, source: str = "pack") -> WorkPack:
    c = _Check()
    top = c.mapping(
        data,
        "pack",
        required={"schema", "id", "name", "description", "actors"},
        optional={"identifiers", "title_patterns"},
    )
    if top.get("schema") != SCHEMA_VERSION:
        c.add(f"schema must be {SCHEMA_VERSION}")
    pack_id = c.name(top.get("id"), "id", PACK_ID)
    actors = c.names(top.get("actors"), "actors")
    identifiers: list[PackIdentifier] = []
    for i, rule in enumerate(top.get("identifiers", []) or []):
        where = f"identifiers[{i}]"
        body = c.mapping(rule, where, {"kind", "pattern"}, set())
        identifiers.append(
            PackIdentifier(
                c.choice(body.get("kind"), f"{where}.kind", IDENTIFIER_KINDS),
                c.regex(body.get("pattern"), f"{where}.pattern"),
            )
        )
    titles_raw = top.get("title_patterns", []) or []
    if not isinstance(titles_raw, list):
        c.add("title_patterns must be a list")
        titles_raw = []
    titles = tuple(c.regex(p, f"title_patterns[{i}]") for i, p in enumerate(titles_raw))
    pack = WorkPack(
        id=pack_id,
        name=c.text(top.get("name"), "name", 80),
        description=c.text(top.get("description"), "description"),
        actors=actors,
        identifiers=tuple(identifiers),
        title_patterns=titles,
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
