"""What the pack API is, and whether a change to it would break a pack.

    python tools/pack_api.py            write tests/fixtures/pack_api.json again
    python tools/pack_api.py --break    the same, although packs would break

``API`` is the list that docs/architecture/pack-api.md promises to keep. The snapshot has
the arguments, fields, defaults and values behind these names. A test compares it with the
code, so no change goes unseen, and ``breaking`` says which changes a pack would notice.

Not in the snapshot: limits on the values of a field, such as a pattern, and the checks in
the validators. The packs in tests/fixtures/frozen_packs/ are there for those.
"""

import argparse
import inspect
import json
import re
import sys
from enum import Enum
from importlib import import_module
from pathlib import Path
from typing import Any

from pydantic import BaseModel

SNAPSHOT = Path(__file__).parents[1] / "tests" / "fixtures" / "pack_api.json"

API: dict[str, tuple[str, ...]] = {
    "pqlatte.packs": ("AttackPack", "PackInfo", "Result", "RunContext", "Surface"),
    "pqlatte.evidence": ("Evidence", "EvidenceKind", "Finding", "Outcome"),
    "pqlatte.verdict": ("Verdict",),
    "pqlatte.vuln": ("Severity", "Vulnerability"),
    "pqlatte.scope": ("Activity",),
    "pqlatte.targets": ("client_bind", "harness_argv", "parse_target"),
    "pqlatte.engines": ("NetworkEngine",),
    "pqlatte.engines.openssl": ("Handshake", "OpenSSLEngine", "TlsEngine"),
    "pqlatte.tls": ("Observation", "Offer", "REFUSALS", "classify", "offer"),
}

# Parts of these classes that PQLatte uses itself and may change.
INTERNAL: dict[str, frozenset[str]] = {
    "AttackPack": frozenset({"accepts", "activity_on"}),
    "RunContext": frozenset({"addresses", "limiter"}),
    "Surface": frozenset({"WEB3"}),
    "OpenSSLEngine": frozenset({"binary", "certificates", "select", "suites", "version"}),
    "Observation": frozenset({"pq_names"}),
}

type Described = dict[str, Any]


def _text(value: object) -> str:
    """A type or a default, written the same with every version of Python and pydantic."""
    if value is inspect.Parameter.empty:
        return ""
    text = value if isinstance(value, str) else inspect.formatannotation(value)
    text = re.sub(r"\bAnnotated\[([^,\]]+), .*\)\]", r"\1", text)
    return re.sub(r"\bpqlatte(\.\w+)*\.(?=\w)|\btyping\.|\bcollections\.abc\.", "", text)


def _parameters(function: Any) -> list[Described]:
    found: list[Described] = []
    for p in inspect.signature(function).parameters.values():
        one: Described = {"name": p.name, "kind": p.kind.name, "type": _text(p.annotation)}
        if p.default is not p.empty:
            one["default"] = _text(repr(p.default))
        found.append(one)
    return found


def _function(function: Any) -> Described:
    returns = inspect.signature(function).return_annotation
    return {"parameters": _parameters(function), "returns": _text(returns)}


def _model_fields(cls: type[BaseModel]) -> list[Described]:
    found: list[Described] = []
    for name, field in cls.model_fields.items():
        one: Described = {"name": name, "kind": "KEYWORD_ONLY", "type": _text(field.annotation)}
        if field.default_factory is not None:
            one["default"] = "<made for each object>"
        elif not field.is_required():
            one["default"] = _text(repr(field.default))
        found.append(one)
    return found


def _class(cls: type) -> Described:
    is_model = issubclass(cls, BaseModel)
    out: Described = {"parameters": _model_fields(cls) if is_model else _parameters(cls)}
    fields = {p["name"] for p in out["parameters"]}
    attributes: dict[str, Described] = {}
    methods: dict[str, Described] = {}
    for name in sorted({**vars(cls), **inspect.get_annotations(cls)}):
        if name.startswith(("_", "model_")) or name in fields:
            continue
        value = vars(cls).get(name)
        if isinstance(value, property):
            attributes[name] = {"type": _text(inspect.signature(value.fget).return_annotation)}  # type: ignore[arg-type]
        elif inspect.isroutine(value):
            methods[name] = _function(getattr(cls, name))
        else:
            attributes[name] = {"type": _text(inspect.get_annotations(cls).get(name, ""))}
            if name in vars(cls):
                attributes[name]["default"] = _text(repr(value))
    out |= {"attributes": attributes, "methods": methods}
    out["bases"] = [b.__name__ for b in cls.__bases__]
    # Everything a subclass, or an engine that follows a protocol, has to bring along.
    out["to_implement"] = sorted(getattr(cls, "__abstractmethods__", ()))
    if getattr(cls, "_is_protocol", False):
        out["parameters"] = []
        out["to_implement"] = sorted(attributes | methods)
    return out


def _without(described: Described, internal: frozenset[str]) -> Described:
    out = dict(described)
    for part in ("values", "attributes", "methods"):
        if part in out:
            out[part] = {k: v for k, v in out[part].items() if k not in internal}
    if "parameters" in out:
        out["parameters"] = [p for p in out["parameters"] if p["name"] not in internal]
    return out


def describe(name: str, thing: Any) -> Described:
    """What a pack can see of one name of the API."""
    if isinstance(thing, type) and issubclass(thing, Enum):
        found = _class(thing) | {"values": {m.name: m.value for m in thing}}
        del found["parameters"], found["to_implement"]
        members = found["values"]
        found["attributes"] = {k: v for k, v in found["attributes"].items() if k not in members}
    elif isinstance(thing, type):
        found = _class(thing)
    elif isinstance(thing, frozenset):
        found = {"values": {str(x): str(x) for x in sorted(thing)}}
    elif inspect.isfunction(thing):
        found = _function(thing)
    else:
        found = {"type": _text(repr(thing))}
    return _without(found, INTERNAL.get(name, frozenset()))


def current() -> dict[str, Described]:
    return {
        f"{module}.{name}": describe(name, getattr(import_module(module), name))
        for module, names in API.items()
        for name in names
    }


_POSITIONAL = {"POSITIONAL_ONLY", "POSITIONAL_OR_KEYWORD"}


def _call_breaks(where: str, old: list[Described], new: list[Described]) -> list[str]:
    now = {p["name"]: p for p in new}
    known = {p["name"] for p in old}
    out = []
    for p in old:
        if p["name"] not in now:
            out.append(f"{where}: {p['name']} is gone")
        elif now[p["name"]] != p:
            out.append(f"{where}: {p['name']} is not what it was")
    out += [
        f"{where}: {p['name']} is new and has no default"
        for p in new
        if p["name"] not in known and "default" not in p and not p["kind"].startswith("VAR_")
    ]
    before = [p["name"] for p in old if p["kind"] in _POSITIONAL and p["name"] in now]
    after = [p["name"] for p in new if p["kind"] in _POSITIONAL]
    if after[: len(before)] != before:
        out.append(f"{where}: the arguments have another order")
    return out


def _one_breaks(where: str, old: Described, new: Described) -> list[str]:
    if old.keys() != new.keys():
        return [f"{where}: is another kind of thing"]
    out = []
    if "parameters" in old:
        out += _call_breaks(where, old["parameters"], new["parameters"])
    out += [
        f"{where}: {k} is not what it was"
        for k in ("type", "returns", "bases")
        if old.get(k) != new.get(k)
    ]
    for part in ("values", "attributes"):
        for k, v in old.get(part, {}).items():
            if k not in new[part]:
                out.append(f"{where}: {k} is gone")
            elif new[part][k] != v:
                out.append(f"{where}: {k} is not what it was")
    for k, v in old.get("methods", {}).items():
        if k not in new["methods"]:
            out.append(f"{where}: {k} is gone")
        else:
            out += _one_breaks(f"{where}.{k}", v, new["methods"][k])
    more = set(new.get("to_implement", ())) - set(old.get("to_implement", ()))
    return out + [f"{where}: {k} has to be implemented now" for k in sorted(more)]


def breaking(old: dict[str, Described], new: dict[str, Described]) -> list[str]:
    """Why a pack that works with ``old`` may not work with ``new``. Empty: it does.

    Strict: any other type or default counts, even one that takes more than before.
    """
    out = []
    for name, described in old.items():
        if name not in new:
            out.append(f"{name}: is gone")
        else:
            out += _one_breaks(name, described, new[name])
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Write the snapshot of the pack API again.")
    parser.add_argument("--break", dest="allowed", action="store_true", help="packs may break")
    allowed: bool = parser.parse_args().allowed
    now = current()
    if SNAPSHOT.exists():
        problems = breaking(json.loads(SNAPSHOT.read_text(encoding="utf-8")), now)
        print("\n".join(problems))
        if problems and not allowed:
            print("Nothing written: packs would break, see docs/architecture/pack-api.md.")
            return 1
    SNAPSHOT.write_text(json.dumps(now, indent=1) + "\n", encoding="utf-8")
    print(SNAPSHOT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
