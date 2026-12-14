"""Actor manifests: parsing and strict validation (design §12, decision D16).

A manifest is reviewed data, not code, so it is checked hard: unknown keys, bad
regular expressions, dangling object names and any non-read capability are refused.
``ManifestError`` lists every problem found, so one review round can fix them all.

Format (YAML, ``schema: 1``)::

    schema: 1
    id: todoist                    # [a-z][a-z0-9_]{1,31}
    name: Todoist
    version: 1
    egress_hosts: [api.todoist.com]
    operations: [check, search, fetch]
    allowlist: {kind: projects, description: ..., pattern: '^...$'}
    credential: {type: ..., scopes: [...], setup: ..., reconnect: ...}
    recognises:
      identifiers: [{name: ..., pattern: ..., object: task}]
      links: [{host: app.todoist.com, path: '^/...$', object: task}]
    objects: {task: {states: [completed, responsible_uid], stage: coordination},
              comment: {states: [posted_at], time: posted_at}}  # time: what dates it
    search: {identifiers: [request_uuid], free_text: true, max_results: 20}
    links_out: {task: [description]}
    interventions:
      - {kind: task_assigned_to_owner, object: task, when: {completed: false},
         evidence: [completed, responsible_uid]}
    capabilities:
      - {id: todoist.read, description: ..., operations: [read], risk: low, approval: none}
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SCHEMA_VERSION = 1
KNOWN_OPERATIONS: frozenset[str] = frozenset({"check", "search", "fetch"})
REQUIRED_OPERATIONS: frozenset[str] = frozenset({"check"})
CAPABILITY_OPERATIONS: frozenset[str] = frozenset({"read"})  # D10: read only in v0.1
RISKS: frozenset[str] = frozenset({"low", "medium", "high"})
APPROVALS: frozenset[str] = frozenset({"none", "owner"})
CREDENTIAL_TYPES: frozenset[str] = frozenset(
    {"personal_api_token", "github_app_installation", "service_account", "test"}
)
IDENTIFIER_KINDS: frozenset[str] = frozenset({"request_uuid", "response_uuid", "label"})
# Where an artifact sits in a work trail (design §7.2).
STAGES: frozenset[str] = frozenset(
    {"brief", "research", "findings", "review", "coordination", "engineering", "delivery"}
)

_ID = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_TEXT = 500
MAX_PATTERN = 300
MAX_SEARCH_RESULTS = 50


class ManifestError(Exception):
    """A manifest or pack is invalid. ``problems`` lists every reason."""

    def __init__(self, source: str, problems: list[str]) -> None:
        self.source = source
        self.problems = problems
        super().__init__(f"{source}: " + "; ".join(problems))


@dataclass(frozen=True, slots=True)
class IdentifierRule:
    name: str
    pattern: re.Pattern[str]
    object: str


@dataclass(frozen=True, slots=True)
class LinkRule:
    host: str
    path: re.Pattern[str]
    object: str


@dataclass(frozen=True, slots=True)
class InterventionRule:
    kind: str
    object: str
    when: tuple[tuple[str, object], ...]
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Capability:
    id: str
    description: str
    operations: tuple[str, ...]
    risk: str
    approval: str


@dataclass(frozen=True, slots=True)
class Credential:
    type: str
    scopes: tuple[str, ...]
    setup: str
    reconnect: str
    # The one URL the adapter may POST to, to exchange its stored credential for a
    # short-lived token (a GitHub installation token, a Google access token). Every
    # other request is a read. None: the stored credential is used as it is.
    token_url: re.Pattern[str] | None = None


@dataclass(frozen=True, slots=True)
class Allowlist:
    kind: str
    description: str
    pattern: re.Pattern[str]

    def accepts(self, value: str) -> bool:
        return isinstance(value, str) and self.pattern.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class Search:
    identifiers: tuple[str, ...]
    free_text: bool
    max_results: int


@dataclass(frozen=True, slots=True)
class ActorManifest:
    id: str
    name: str
    version: int
    egress_hosts: frozenset[str]
    operations: frozenset[str]
    allowlist: Allowlist
    credential: Credential
    identifiers: tuple[IdentifierRule, ...]
    links: tuple[LinkRule, ...]
    objects: dict[str, tuple[str, ...]]
    stages: dict[str, str]  # object -> default trail stage, where the manifest gives one
    search: Search | None
    links_out: dict[str, tuple[str, ...]]
    interventions: tuple[InterventionRule, ...]
    capabilities: tuple[Capability, ...]
    times: dict[str, str]  # object -> the state field that dates it, where one does


def _token_url(c: _Check, value: Any) -> re.Pattern[str] | None:
    """The token endpoint pattern: an anchored https URL, matched whole."""
    if value is None:
        return None
    pattern = c.regex(value, "credential.token_url")
    if not (isinstance(value, str) and value.startswith("^https://") and value.endswith("$")):
        c.add("credential.token_url must be an anchored pattern for an https URL (^https://…$)")
    return pattern


class _Check:
    """Collects problems while reading a mapping, so every error is reported at once."""

    def __init__(self) -> None:
        self.problems: list[str] = []

    def add(self, problem: str) -> None:
        self.problems.append(problem)

    def mapping(self, value: Any, where: str, required: set[str], optional: set[str]) -> dict:
        if not isinstance(value, dict):
            self.add(f"{where} must be a mapping")
            return {}
        keys = {k for k in value if isinstance(k, str)}
        if len(keys) != len(value):
            self.add(f"{where} keys must be text")
        for key in sorted(required - keys):
            self.add(f"{where}.{key} is required")
        for key in sorted(keys - required - optional):
            self.add(f"{where}.{key} is not a known field")
        return value

    def text(self, value: Any, where: str, limit: int = MAX_TEXT) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            self.add(f"{where} must be text of 1 to {limit} characters")
            return ""
        if any(ord(ch) < 0x20 and ch not in "\n" for ch in value):
            self.add(f"{where} must not contain control characters")
        return value

    def name(self, value: Any, where: str, rule: re.Pattern[str] = _NAME) -> str:
        if not isinstance(value, str) or not rule.fullmatch(value):
            self.add(f"{where} must match {rule.pattern}")
            return ""
        return value

    def names(self, value: Any, where: str, *, allow_empty: bool = False) -> tuple[str, ...]:
        if not isinstance(value, list) or (not value and not allow_empty):
            self.add(f"{where} must be a {'' if allow_empty else 'non-empty '}list")
            return ()
        out = tuple(self.name(v, f"{where}[{i}]") for i, v in enumerate(value))
        if len(set(out)) != len(out):
            self.add(f"{where} has duplicates")
        return out

    def regex(self, value: Any, where: str) -> re.Pattern[str]:
        text = self.text(value, where, MAX_PATTERN)
        try:
            return re.compile(text or "(?!)")
        except re.error as exc:
            self.add(f"{where} is not a valid regular expression ({exc})")
            return re.compile("(?!)")

    def items(self, value: Any, where: str) -> list[Any]:
        """A list field that may be left out; anything else is reported, not iterated."""
        if value is None:
            return []
        if not isinstance(value, list):
            self.add(f"{where} must be a list")
            return []
        return value

    def choice(self, value: Any, where: str, allowed: frozenset[str]) -> str:
        if not isinstance(value, str) or value not in allowed:
            self.add(f"{where} must be one of: {', '.join(sorted(allowed))}")
            return ""
        return value

    def integer(self, value: Any, where: str, low: int, high: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            self.add(f"{where} must be an integer from {low} to {high}")
            return low
        return value


def read_yaml(path: Path) -> Any:
    """Load one YAML document with the safe loader only."""
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def parse_manifest(data: Any, source: str = "manifest") -> ActorManifest:
    c = _Check()
    top = c.mapping(
        data,
        "manifest",
        required={
            "schema",
            "id",
            "name",
            "version",
            "egress_hosts",
            "operations",
            "allowlist",
            "credential",
            "objects",
            "capabilities",
        },
        optional={"recognises", "search", "links_out", "interventions"},
    )
    if top.get("schema") != SCHEMA_VERSION:
        c.add(f"schema must be {SCHEMA_VERSION}")
    actor_id = c.name(top.get("id"), "id", _ID)
    name = c.text(top.get("name"), "name", 80)
    version = c.integer(top.get("version"), "version", 1, 10_000)

    hosts_raw = top.get("egress_hosts")
    hosts: set[str] = set()
    if not isinstance(hosts_raw, list) or not hosts_raw:
        c.add("egress_hosts must be a non-empty list")
    else:
        for i, host in enumerate(hosts_raw):
            if not isinstance(host, str) or not _HOST.fullmatch(host):
                c.add(f"egress_hosts[{i}] must be a lower-case host name with no port")
            else:
                hosts.add(host)

    operations = set(c.names(top.get("operations"), "operations"))
    for op in sorted(operations - KNOWN_OPERATIONS):
        c.add(f"operations: unknown operation {op}")
    for op in sorted(REQUIRED_OPERATIONS - operations):
        c.add(f"operations must include {op}")

    al = c.mapping(top.get("allowlist"), "allowlist", {"kind", "description", "pattern"}, set())
    allowlist = Allowlist(
        c.name(al.get("kind"), "allowlist.kind"),
        c.text(al.get("description"), "allowlist.description"),
        c.regex(al.get("pattern"), "allowlist.pattern"),
    )

    cr = c.mapping(
        top.get("credential"),
        "credential",
        {"type", "scopes", "setup", "reconnect"},
        {"token_url"},
    )
    scopes = cr.get("scopes")
    if not isinstance(scopes, list) or not all(
        isinstance(s, str) and 0 < len(s) <= 100 for s in scopes
    ):
        c.add("credential.scopes must be a list of short text values")
        scopes = []
    credential = Credential(
        c.choice(cr.get("type"), "credential.type", CREDENTIAL_TYPES),
        tuple(scopes),
        c.text(cr.get("setup"), "credential.setup", 1000),
        c.text(cr.get("reconnect"), "credential.reconnect", 1000),
        _token_url(c, cr.get("token_url")),
    )

    objects: dict[str, tuple[str, ...]] = {}
    object_stages: dict[str, str] = {}
    object_times: dict[str, str] = {}
    obj_raw = top.get("objects")
    if not isinstance(obj_raw, dict) or not obj_raw:
        c.add("objects must be a non-empty mapping")
    else:
        for key, spec in obj_raw.items():
            obj = c.name(key, f"objects.{key}")
            body = c.mapping(spec, f"objects.{key}", {"states"}, {"stage", "time"})
            objects[obj] = c.names(body.get("states", []), f"objects.{key}.states")
            if "stage" in body:
                object_stages[obj] = c.choice(body["stage"], f"objects.{key}.stage", STAGES)
            if "time" in body:
                when = c.name(body["time"], f"objects.{key}.time")
                if when and when not in objects[obj]:
                    c.add(f"objects.{key}.time names {when}, which is not under its states")
                object_times[obj] = when

    def known_object(value: Any, where: str) -> str:
        obj = c.name(value, where)
        if obj and obj not in objects:
            c.add(f"{where} names object {obj}, which is not under objects")
        return obj

    rec = c.mapping(top.get("recognises", {}), "recognises", set(), {"identifiers", "links"})
    identifiers: list[IdentifierRule] = []
    for i, rule in enumerate(c.items(rec.get("identifiers"), "recognises.identifiers")):
        where = f"recognises.identifiers[{i}]"
        body = c.mapping(rule, where, {"name", "pattern", "object"}, set())
        identifiers.append(
            IdentifierRule(
                c.name(body.get("name"), f"{where}.name"),
                c.regex(body.get("pattern"), f"{where}.pattern"),
                known_object(body.get("object"), f"{where}.object"),
            )
        )
    links: list[LinkRule] = []
    for i, rule in enumerate(c.items(rec.get("links"), "recognises.links")):
        where = f"recognises.links[{i}]"
        body = c.mapping(rule, where, {"host", "path", "object"}, set())
        host = body.get("host")
        if not isinstance(host, str) or not _HOST.fullmatch(host):
            c.add(f"{where}.host must be a lower-case host name")
            host = ""
        links.append(
            LinkRule(
                host,
                c.regex(body.get("path"), f"{where}.path"),
                known_object(body.get("object"), f"{where}.object"),
            )
        )

    search: Search | None = None
    if "search" in top:
        if "search" not in operations:
            c.add("search is described but operations does not include search")
        body = c.mapping(
            top["search"], "search", {"identifiers", "free_text", "max_results"}, set()
        )
        kinds = c.names(body.get("identifiers", []), "search.identifiers", allow_empty=True)
        for kind in kinds:
            if kind and kind not in IDENTIFIER_KINDS:
                c.add(f"search.identifiers: unknown identifier kind {kind}")
        free_text = body.get("free_text")
        if not isinstance(free_text, bool):
            c.add("search.free_text must be true or false")
            free_text = False
        search = Search(
            kinds,
            free_text,
            c.integer(body.get("max_results"), "search.max_results", 1, MAX_SEARCH_RESULTS),
        )
    elif "search" in operations:
        c.add("operations includes search but there is no search section")

    links_out: dict[str, tuple[str, ...]] = {}
    lo_raw = top.get("links_out", {}) or {}
    if not isinstance(lo_raw, dict):
        c.add("links_out must be a mapping")
    else:
        for key, fields in lo_raw.items():
            obj = known_object(key, f"links_out.{key}")
            links_out[obj] = c.names(fields, f"links_out.{key}")

    interventions: list[InterventionRule] = []
    for i, rule in enumerate(c.items(top.get("interventions"), "interventions")):
        where = f"interventions[{i}]"
        body = c.mapping(rule, where, {"kind", "object", "when", "evidence"}, set())
        obj = known_object(body.get("object"), f"{where}.object")
        states = set(objects.get(obj, ()))
        when_raw = body.get("when")
        when: list[tuple[str, object]] = []
        if not isinstance(when_raw, dict) or not when_raw:
            c.add(f"{where}.when must be a non-empty mapping of state to value")
        else:
            for field, expected in when_raw.items():
                if field not in states:
                    c.add(f"{where}.when names state {field}, which {obj} does not report")
                if not isinstance(expected, str | bool | int) or isinstance(expected, float):
                    c.add(f"{where}.when.{field} must be text, a number or true/false")
                when.append((str(field), expected))
        evidence = c.names(body.get("evidence"), f"{where}.evidence")
        for field in evidence:
            if field and field not in states:
                c.add(f"{where}.evidence names state {field}, which {obj} does not report")
        interventions.append(
            InterventionRule(c.name(body.get("kind"), f"{where}.kind"), obj, tuple(when), evidence)
        )

    capabilities: list[Capability] = []
    caps_raw = top.get("capabilities")
    if not isinstance(caps_raw, list) or not caps_raw:
        c.add("capabilities must be a non-empty list")
        caps_raw = []
    for i, cap in enumerate(caps_raw):
        where = f"capabilities[{i}]"
        body = c.mapping(cap, where, {"id", "description", "operations", "risk", "approval"}, set())
        cap_id = body.get("id")
        if not isinstance(cap_id, str) or not re.fullmatch(
            rf"{re.escape(actor_id)}\.[a-z][a-z0-9_]{{0,31}}", cap_id
        ):
            c.add(f"{where}.id must be {actor_id}.<name>")
            cap_id = ""
        ops = c.names(body.get("operations"), f"{where}.operations")
        for op in ops:
            if op and op not in CAPABILITY_OPERATIONS:
                c.add(f"{where}.operations: {op} is not allowed in v0.1 (read only, D10)")
        capabilities.append(
            Capability(
                cap_id,
                c.text(body.get("description"), f"{where}.description"),
                ops,
                c.choice(body.get("risk"), f"{where}.risk", RISKS),
                c.choice(body.get("approval"), f"{where}.approval", APPROVALS),
            )
        )
    if len({cap.id for cap in capabilities}) != len(capabilities):
        c.add("capabilities ids must be unique")

    if c.problems:
        raise ManifestError(source, c.problems)
    return ActorManifest(
        id=actor_id,
        name=name,
        version=version,
        egress_hosts=frozenset(hosts),
        operations=frozenset(operations),
        allowlist=allowlist,
        credential=credential,
        identifiers=tuple(identifiers),
        links=tuple(links),
        objects=objects,
        stages=object_stages,
        search=search,
        links_out=links_out,
        interventions=tuple(interventions),
        capabilities=tuple(capabilities),
        times=object_times,
    )


def load_manifest(path: Path) -> ActorManifest:
    try:
        data = read_yaml(path)
    except yaml.YAMLError as exc:
        raise ManifestError(path.name, [f"not valid YAML ({exc.__class__.__name__})"]) from None
    manifest = parse_manifest(data, path.name)
    if path.stem != manifest.id:
        raise ManifestError(path.name, [f"file name must be {manifest.id}.yaml"])
    return manifest
