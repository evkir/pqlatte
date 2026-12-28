"""JSON Schemas of the files that PQLatte writes for other programs.

The schemas are made from the models and shipped as files, so that they are
the same whatever version of Pydantic is installed. ``tools/schemas.py`` writes
them again; a test fails when a model and its file no longer agree.
"""

from enum import StrEnum
from importlib import resources
from typing import Any

from pydantic.json_schema import models_json_schema

from pqlatte.bench import Benchmark
from pqlatte.claim_checks import ClaimsReport
from pqlatte.discovery import Discovery
from pqlatte.evidence_data import OPTIONAL, SHAPES
from pqlatte.formats import SCHEMA_VERSION, Document
from pqlatte.report import Report

DIALECT = "https://json-schema.org/draft/2020-12/schema"
BASE = "https://raw.githubusercontent.com/evkir/pqlatte/main/src/pqlatte/data/schema/"


class Name(StrEnum):
    """The command that writes the file; ``evidence`` is about the data inside a scan."""

    SCAN = "scan"
    CLAIMS = "claims"
    DISCOVER = "discover"
    BENCH = "bench"
    EVIDENCE = "evidence"


MODELS: dict[Name, type[Document]] = {
    Name.SCAN: Report,
    Name.CLAIMS: ClaimsReport,
    Name.DISCOVER: Discovery,
    Name.BENCH: Benchmark,
}
_TITLES = {
    Name.SCAN: "PQLatte scan report",
    Name.CLAIMS: "PQLatte claims report",
    Name.DISCOVER: "PQLatte discovery",
    Name.BENCH: "PQLatte benchmark",
}
_NAMED = ("properties", "$defs")  # what is in them is named by us, not by JSON Schema


def file_name(name: Name) -> str:
    return f"{name}-{SCHEMA_VERSION}.schema.json"


def _tidy(node: Any) -> Any:
    """Without titles that repeat the names, and without defaults: every field is written."""
    if isinstance(node, list):
        return [_tidy(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {
        k: {n: _tidy(s) for n, s in v.items()} if k in _NAMED else _tidy(v)
        for k, v in node.items()
        if k not in {"title", "default"}
    }
    out.pop(OPTIONAL, None)
    if out.get("type") == "object" and "properties" in out:
        given = node["properties"]
        out["required"] = [n for n in out["properties"] if not given[n].get(OPTIONAL)]
    return out


def _open(node: Any) -> Any:
    """Lets objects have more keys: a later version of a pack may add some."""
    if isinstance(node, list):
        return [_open(x) for x in node]
    if not isinstance(node, dict):
        return node
    return {k: _open(v) for k, v in node.items() if (k, v) != ("additionalProperties", False)}


def _evidence() -> dict[str, Any]:
    """For a whole scan report: the data of each run has a shape that its pack declares."""
    shapes = {m: None for found in SHAPES.values() for m in found}
    refs, made = models_json_schema([(m, "serialization") for m in shapes])
    defs = _open(_tidy(made)["$defs"])
    rules = []
    for pack, found in sorted(SHAPES.items(), key=lambda item: item[0].info.name):
        info = pack.info
        defs[info.name] = {
            "description": f"{info.name} {info.version}",
            "anyOf": [refs[m, "serialization"] for m in found],
        }
        evidence = {
            "items": {"properties": {"data": {"$ref": f"#/$defs/{info.name}"}}},
        }
        holder = {"items": {"properties": {"evidence": evidence}}}
        rules.append(
            {
                "if": {"properties": {"pack": {"const": info.name}}},
                "then": {
                    "properties": {
                        "findings": holder,
                        "checks": evidence,
                        "vulnerabilities": holder,
                    }
                },
            }
        )
    return {
        "$schema": DIALECT,
        "$id": BASE + file_name(Name.EVIDENCE),
        "title": "Evidence data of PQLatte's built-in packs",
        "description": "Use it on a scan report, next to the schema of the report. It says what"
        " `data` holds for each built-in pack, in the version of the pack that is named.",
        "type": "object",
        "properties": {"runs": {"type": "array", "items": {"allOf": rules}}},
        "$defs": defs,
    }


def build(name: Name) -> dict[str, Any]:
    """The schema as the models have it now."""
    if name is Name.EVIDENCE:
        return _evidence()
    model = MODELS[name]
    schema = _tidy(model.model_json_schema(mode="serialization"))
    head = {
        "$schema": DIALECT,
        "$id": BASE + file_name(name),
        "title": _TITLES[name],
        "description": model.__doc__,
    }
    return head | {k: v for k, v in schema.items() if k not in head}


def text(name: Name) -> str:
    """The published schema."""
    return (resources.files("pqlatte") / "data" / "schema" / file_name(name)).read_text("utf-8")
