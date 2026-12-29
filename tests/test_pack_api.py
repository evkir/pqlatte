"""The pack API that docs/architecture/pack-api.md promises, and what would break it."""

import ast
import copy
import json
import re
import runpy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pqlatte.packs import AttackPack

ROOT = Path(__file__).parents[1]
TOOL = runpy.run_path(str(ROOT / "tools" / "pack_api.py"))
API: dict[str, tuple[str, ...]] = TOOL["API"]
breaking: Callable[[Any, Any], list[str]] = TOOL["breaking"]

SAVED: dict[str, Any] = json.loads((ROOT / "tests" / "fixtures" / "pack_api.json").read_text())


def test_no_change_goes_unseen() -> None:
    now = TOOL["current"]()
    assert breaking(SAVED, now) == [], "packs would break, see docs/architecture/pack-api.md"
    assert now == SAVED, "run python tools/pack_api.py"


def tables_of_the_page() -> tuple[dict[str, tuple[str, ...]], dict[str, frozenset[str]]]:
    page = (ROOT / "docs" / "architecture" / "pack-api.md").read_text()
    rows = {
        name: tuple(re.findall(r"`(\w+)`", rest))
        for name, rest in re.findall(r"^\| `([\w.]+)` \| (.+) \|$", page, re.M)
    }
    names = {k: v for k, v in rows.items() if k.startswith("pqlatte.")}
    return names, {k: frozenset(v) for k, v in rows.items() if k not in names}


def test_the_page_promises_what_the_tool_checks() -> None:
    names, internal = tables_of_the_page()
    assert names == API
    assert internal == TOOL["INTERNAL"]


def test_attack_pack_leaves_names_with_an_underscore_to_the_packs() -> None:
    ours = {n for n in vars(AttackPack) if n.startswith("_") and not n.startswith("__")}
    assert ours == {"_abc_impl"}  # Python's


def changed(name: str, change: Callable[[Any], object]) -> dict[str, Any]:
    new = copy.deepcopy(SAVED)
    change(new[name])
    return new


FINDING = "pqlatte.evidence.Finding"
HANDSHAKE = "pqlatte.engines.openssl.Handshake"
KIND = "pqlatte.evidence.EvidenceKind"
PACK = "pqlatte.packs.AttackPack"
ENGINE = "pqlatte.engines.NetworkEngine"
REFUSALS = "pqlatte.tls.REFUSALS"
CLASSIFY = "pqlatte.tls.classify"
CONTEXT = "pqlatte.packs.RunContext"
NEW = {"name": "x", "kind": "POSITIONAL_OR_KEYWORD", "type": "int"}


@pytest.mark.parametrize(
    ("name", "change", "why"),
    [
        (FINDING, lambda d: d["parameters"].pop(), "reason is gone"),
        (FINDING, lambda d: d["parameters"].append(NEW), "x is new and has no default"),
        (FINDING, lambda d: d["parameters"][4].pop("default"), "reason is not what it was"),
        (HANDSHAKE, lambda d: d["parameters"][1].update(type="str"), "group is not what it was"),
        (HANDSHAKE, lambda d: d["parameters"].insert(0, NEW | {"default": "1"}), "another order"),
        (KIND, lambda d: d["values"].pop("KAT"), "KAT is gone"),
        (KIND, lambda d: d["values"].update(KAT="known"), "KAT is not what it was"),
        (KIND, lambda d: d.update(bases=["Enum"]), "bases is not what it was"),
        (REFUSALS, lambda d: d["values"].pop("protocol_version"), "protocol_version is gone"),
        (PACK, lambda d: d["attributes"].pop("opt_in"), "opt_in is gone"),
        (PACK, lambda d: d["attributes"]["opt_in"].update(default="True"), "opt_in is not what"),
        (PACK, lambda d: d["to_implement"].append("setup"), "setup has to be implemented now"),
        (ENGINE, lambda d: d["to_implement"].append("proxy"), "proxy has to be implemented now"),
        (CONTEXT, lambda d: d["methods"].pop("engine"), "engine is gone"),
        (CONTEXT, lambda d: d["methods"]["engine"].update(returns="None"), "returns is not what"),
        (CLASSIFY, lambda d: d["parameters"].reverse(), "another order"),
        (CLASSIFY, lambda d: d.update(values=d.pop("parameters")), "another kind of thing"),
    ],
)
def test_changes_that_break_packs(name: str, change: Callable[[Any], object], why: str) -> None:
    problems = breaking(SAVED, changed(name, change))
    assert problems
    assert all(p.startswith(name) for p in problems)
    assert any(why in p for p in problems)


@pytest.mark.parametrize(
    ("name", "change"),
    [
        (
            FINDING,
            lambda d: d["parameters"].insert(0, NEW | {"kind": "KEYWORD_ONLY", "default": "1"}),
        ),
        (HANDSHAKE, lambda d: d["parameters"].append(NEW | {"default": "1"})),
        (KIND, lambda d: d["values"].update(PROOF="proof")),
        (REFUSALS, lambda d: d["values"].update(no_group="no_group")),
        (PACK, lambda d: d["attributes"].update(slow={"type": "bool", "default": "False"})),
        (CONTEXT, lambda d: d["methods"].update(log={"parameters": [], "returns": "None"})),
    ],
)
def test_additions_that_do_not(name: str, change: Callable[[Any], object]) -> None:
    new = changed(name, change)
    assert new != SAVED
    assert breaking(SAVED, new) == []


def test_a_name_that_is_gone_breaks_packs_and_a_new_one_does_not() -> None:
    less = {k: v for k, v in SAVED.items() if k != FINDING}
    assert breaking(SAVED, less) == [f"{FINDING}: is gone"]
    assert breaking(less, SAVED) == []


def test_the_tool_does_not_write_a_break_unless_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "api.json"
    old = json.dumps(changed(KIND, lambda d: d["values"].update(GONE="gone")))
    file.write_text(old)
    main = TOOL["main"]
    monkeypatch.setitem(main.__globals__, "SNAPSHOT", file)
    monkeypatch.setattr("sys.argv", ["pack_api.py"])
    assert main() == 1
    assert file.read_text() == old
    assert f"{KIND}: GONE is gone" in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["pack_api.py", "--break"])
    assert main() == 0
    assert json.loads(file.read_text()) == SAVED


def used(source: Path) -> set[str]:
    """Every name of PQLatte that a file imports, also as ``tls.offer`` after an import of tls."""
    tree = ast.parse(source.read_text())
    imports = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module]
    ours = [n for n in imports if str(n.module).partition(".")[0] == "pqlatte"]
    names = {f"{n.module}.{a.name}": a.asname or a.name for n in ours for a in n.names}
    modules = {called: full for full, called in names.items() if full in API}
    whole = [n for n in ast.walk(tree) if isinstance(n, ast.Import)]
    assert not [a for n in whole for a in n.names if a.name.startswith("pqlatte")]
    return (names.keys() - API.keys()) | {
        f"{modules[n.value.id]}.{n.attr}"
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in modules
    }


FROZEN = sorted((ROOT / "tests" / "fixtures" / "frozen_packs").glob("v*/*.py"))
EXAMPLE = ROOT / "examples" / "custom-pack" / "own_clients.py"


@pytest.mark.parametrize("pack", [EXAMPLE, *FROZEN], ids=lambda p: f"{p.parent.name}/{p.name}")
def test_our_packs_use_only_the_api(pack: Path) -> None:
    assert used(pack) <= SAVED.keys()


def test_a_pack_that_uses_more_is_noticed() -> None:
    lab = ROOT / "examples" / "securagen-lab" / "securagen_clients.py"
    extra = "pqlatte.builtin_packs.tls_negotiation.TlsPqNegotiationPack"
    assert used(lab) - SAVED.keys() == {extra}


def test_the_frozen_packs_use_every_name() -> None:
    assert set().union(*map(used, FROZEN)) == SAVED.keys()
