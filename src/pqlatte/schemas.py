"""JSON Schemas of the files that PQLatte writes for other programs.

The schemas are made from the models and shipped as files, so that they are
the same whatever version of Pydantic is installed. ``tools/schemas.py`` writes
them again; a test fails when a model and its file no longer agree.
"""

from enum import StrEnum
from importlib import resources
from typing import Any

from pqlatte.bench import Benchmark
from pqlatte.claim_checks import ClaimsReport
from pqlatte.discovery import Discovery
from pqlatte.formats import SCHEMA_VERSION, Document
from pqlatte.report import Report

DIALECT = "https://json-schema.org/draft/2020-12/schema"
BASE = "https://raw.githubusercontent.com/evkir/pqlatte/main/src/pqlatte/data/schema/"


class Name(StrEnum):
    """The command that writes the file."""

    SCAN = "scan"
    CLAIMS = "claims"
    DISCOVER = "discover"
    BENCH = "bench"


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
    if out.get("type") == "object" and "properties" in out:
        out["required"] = list(out["properties"])
    return out


def build(name: Name) -> dict[str, Any]:
    """The schema as the models have it now."""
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
