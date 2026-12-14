"""Actor manifests, work packs and the registry (design §12, §12.1)."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest
import yaml

from bosworth.actors.manifest import ManifestError, load_manifest, parse_manifest
from bosworth.actors.pack import load_pack, parse_pack
from bosworth.actors.registry import MANIFEST_ROOT, load_registry
from tests._actors import FakeAdapter

TODOIST = MANIFEST_ROOT / "actors" / "todoist.yaml"


def todoist() -> dict:
    return yaml.safe_load(TODOIST.read_text())


def problems(data: dict) -> list[str]:
    with pytest.raises(ManifestError) as exc:
        parse_manifest(data)
    return exc.value.problems


def test_shipped_manifests_and_pack_load():
    registry = load_registry(adapters={})
    assert sorted(registry.actors) == ["drive", "github", "todoist"]
    assert list(registry.packs) == ["agent-coordination"]
    assert registry.packs["agent-coordination"].actors == ("todoist", "drive", "github")
    # design §6: the whole egress allowlist comes from the three manifests
    assert registry.egress_hosts == {
        "api.todoist.com",
        "api.github.com",
        "www.googleapis.com",
        "oauth2.googleapis.com",
    }


def test_shipped_adapters_are_todoist_and_github_so_far():
    # Todoist arrived in PR 6 and GitHub in PR 8; Drive arrives in PR 9 and until then
    # is honestly unavailable.
    registry = load_registry()
    with_adapter = {a.id for a in registry.actors.values() if a.adapter is not None}
    assert with_adapter == {"todoist", "github"}


def test_every_shipped_capability_is_read_only():
    for actor in load_registry(adapters={}).actors.values():
        for cap in actor.manifest.capabilities:
            assert cap.operations == ("read",)
            assert cap.id.startswith(f"{actor.id}.")


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda m: m.update(extra=1), "extra is not a known field"),
        (lambda m: m.update(schema=2), "schema must be 1"),
        (lambda m: m.update(id="Todoist!"), "id must match"),
        (lambda m: m.update(egress_hosts=["https://api.todoist.com"]), "egress_hosts[0]"),
        (lambda m: m.update(egress_hosts=["api.todoist.com:8443"]), "no port"),
        (lambda m: m.update(operations=["search", "fetch"]), "must include check"),
        (lambda m: m.update(operations=["check", "write"]), "unknown operation write"),
        (lambda m: m["allowlist"].update(pattern="(unclosed"), "not a valid regular"),
        (lambda m: m["credential"].update(type="password"), "credential.type"),
        (lambda m: m["capabilities"][0].update(operations=["write"]), "read only"),
        (lambda m: m["capabilities"][0].update(id="github.read"), "must be todoist.<name>"),
        (lambda m: m["interventions"][0]["when"].update(colour="red"), "state colour"),
        (lambda m: m["interventions"][0].update(object="ghost"), "object ghost"),
        (lambda m: m["recognises"]["links"][0].update(object="ghost"), "object ghost"),
        (lambda m: m.pop("search"), "no search section"),
        (lambda m: m["search"].update(identifiers=["phone"]), "unknown identifier kind"),
        (lambda m: m["search"].update(max_results=500), "max_results"),
        (lambda m: m.update(capabilities=[]), "capabilities must be a non-empty list"),
    ],
)
def test_invalid_manifest_is_refused(change, expected):
    data = todoist()
    change(data)
    assert any(expected in p for p in problems(data)), problems(data)


def test_every_problem_is_reported_at_once():
    data = todoist()
    data["extra"] = 1
    data["allowlist"]["pattern"] = "("
    data["capabilities"][0]["operations"] = ["write"]
    assert len(problems(data)) >= 3


def test_manifest_file_name_must_match_its_id(tmp_path):
    path = tmp_path / "other.yaml"
    path.write_text(TODOIST.read_text())
    with pytest.raises(ManifestError, match=r"file name must be todoist\.yaml"):
        load_manifest(path)


def test_manifest_yaml_uses_the_safe_loader(tmp_path):
    path = tmp_path / "todoist.yaml"
    path.write_text("!!python/object/apply:os.system ['true']\n")
    with pytest.raises(ManifestError, match="not valid YAML"):
        load_manifest(path)


def test_allowlist_pattern_is_a_full_match():
    manifest = parse_manifest(todoist())
    assert manifest.allowlist.accepts("6Jf8VQXxpwv56VQ7")
    assert not manifest.allowlist.accepts("6Jf8 VQ")
    assert not manifest.allowlist.accepts("abc/../def")


def test_pack_refuses_unknown_fields_and_kinds():
    pack = yaml.safe_load((MANIFEST_ROOT / "packs" / "agent-coordination.yaml").read_text())
    bad = copy.deepcopy(pack)
    bad["identifiers"][0]["kind"] = "phone"
    bad["allowlist"] = {"todoist": ["x"]}
    with pytest.raises(ManifestError) as exc:
        parse_pack(bad)
    text = " ".join(exc.value.problems)
    assert "identifiers[0].kind" in text and "allowlist is not a known field" in text


def test_pack_holds_no_account_ids():
    # Allowlist values are per tenant (enable-pack), never in the public pack file.
    raw = (MANIFEST_ROOT / "packs" / "agent-coordination.yaml").read_text()
    data = yaml.safe_load(raw)
    assert set(data) == {"schema", "id", "name", "description", "actors", "identifiers",
                         "stages", "next_action"}  # fmt: skip
    assert load_pack(MANIFEST_ROOT / "packs" / "agent-coordination.yaml").id == data["id"]


def _copy_root(tmp_path: Path) -> Path:
    root = tmp_path / "manifests"
    shutil.copytree(MANIFEST_ROOT, root, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    return root


def test_registry_refuses_pack_naming_unknown_actor(tmp_path):
    root = _copy_root(tmp_path)
    (root / "actors" / "drive.yaml").unlink()
    with pytest.raises(ManifestError, match="names actor drive, which has no manifest"):
        load_registry(root, adapters={})


def test_registry_collects_problems_from_every_file(tmp_path):
    root = _copy_root(tmp_path)
    (root / "actors" / "github.yaml").write_text("schema: 1\nid: github\n")
    (root / "packs" / "agent-coordination.yaml").write_text("schema: 9\n")
    with pytest.raises(ManifestError) as exc:
        load_registry(root, adapters={})
    text = " ".join(exc.value.problems)
    assert "github.yaml" in text and "agent-coordination.yaml" in text


def test_adapter_missing_a_declared_operation_stops_startup():
    class CheckOnly:
        actor_id = "todoist"
        egress_hosts = frozenset({"api.todoist.com"})

        def check(self, ctx):  # pragma: no cover - never called
            raise AssertionError

    with pytest.raises(ManifestError, match="lacks the declared operation search"):
        load_registry(adapters={"todoist": CheckOnly()})


def test_adapter_contacting_an_undeclared_host_stops_startup():
    adapter = FakeAdapter("todoist", frozenset({"api.todoist.com", "evil.example"}))
    with pytest.raises(ManifestError, match=r"contacts evil\.example"):
        load_registry(adapters={"todoist": adapter})


def test_adapter_for_the_wrong_actor_stops_startup():
    adapter = FakeAdapter("github", frozenset({"api.todoist.com"}))
    with pytest.raises(ManifestError, match="actor_id does not match"):
        load_registry(adapters={"todoist": adapter})


def test_adapter_implementing_an_undeclared_operation_stops_startup(tmp_path):
    root = _copy_root(tmp_path)
    path = root / "actors" / "todoist.yaml"
    data = yaml.safe_load(path.read_text())
    data["operations"] = ["check"]
    del data["search"]
    path.write_text(yaml.safe_dump(data))
    adapters = {"todoist": FakeAdapter("todoist", frozenset({"api.todoist.com"}))}
    with pytest.raises(ManifestError) as exc:
        load_registry(root, adapters=adapters)
    text = " ".join(exc.value.problems)
    assert "implements fetch, which its manifest does not declare" in text
    assert "implements search, which its manifest does not declare" in text


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("credential", "type"), ["test"]),
        (("credential", "type"), {"a": 1}),
        (("capabilities", 0, "risk"), ["low"]),
        (("capabilities", 0, "approval"), {"none": 1}),
    ],
)
def test_non_text_choice_is_reported_not_raised(path, value):
    data = todoist()
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    assert any(f"{path[-1]} must be one of" in p for p in problems(data))


@pytest.mark.parametrize(
    ("where", "value"),
    [
        (("recognises", "identifiers"), 1),
        (("recognises", "identifiers"), {}),
        (("recognises", "links"), "x"),
        (("interventions",), {"a": 1}),
    ],
)
def test_collection_fields_must_be_lists(where, value):
    data = todoist()
    target = data
    for key in where[:-1]:
        target = target[key]
    target[where[-1]] = value
    assert f"{'.'.join(where)} must be a list" in problems(data)


@pytest.mark.parametrize("value", [1, {}, "x"])
def test_pack_identifiers_must_be_a_list(value):
    pack = yaml.safe_load((MANIFEST_ROOT / "packs" / "agent-coordination.yaml").read_text())
    pack["identifiers"] = value
    with pytest.raises(ManifestError) as exc:
        parse_pack(pack)
    assert "identifiers must be a list" in exc.value.problems


def test_pack_identifier_kind_must_be_text():
    pack = yaml.safe_load((MANIFEST_ROOT / "packs" / "agent-coordination.yaml").read_text())
    pack["identifiers"][0]["kind"] = ["request_uuid"]
    with pytest.raises(ManifestError) as exc:
        parse_pack(pack)
    assert any("identifiers[0].kind" in p for p in exc.value.problems)
