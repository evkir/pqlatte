"""The published JSON schemas."""

import json
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from pqlatte import schemas
from pqlatte.cli import app
from pqlatte.formats import Document
from tests.test_formats import DOCUMENTS

NAMES = list(schemas.Name)


@pytest.mark.parametrize("name", NAMES)
def test_the_published_schema_is_what_the_models_say(name: schemas.Name) -> None:
    assert json.loads(schemas.text(name)) == schemas.build(name), "run python tools/schemas.py"


@pytest.mark.parametrize("name", NAMES)
def test_the_schema_is_valid_and_has_its_own_address(name: schemas.Name) -> None:
    schema = json.loads(schemas.text(name))
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["$id"].endswith(f"/data/schema/{schemas.file_name(name)}")
    assert schema["properties"]["schema_version"]["const"] == "1"


def objects(node: Any) -> list[dict[str, Any]]:
    if isinstance(node, list):
        return [o for x in node for o in objects(x)]
    if not isinstance(node, dict):
        return []
    here = [node] if node.get("additionalProperties") is False else []
    return here + [o for x in node.values() for o in objects(x)]


@pytest.mark.parametrize("name", NAMES)
def test_every_field_is_always_there(name: schemas.Name) -> None:
    found = objects(json.loads(schemas.text(name)))
    assert found
    for node in found:
        assert node["required"] == list(node["properties"])


def test_a_property_that_is_called_like_a_keyword_stays() -> None:
    vulnerability = json.loads(schemas.text(schemas.Name.SCAN))["$defs"]["Vulnerability"]
    assert "title" in vulnerability["properties"]


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda d: type(d).__name__)
def test_a_new_field_or_version_does_not_fit(document: Document) -> None:
    name = next(n for n, m in schemas.MODELS.items() if m is type(document))
    check = jsonschema.Draft202012Validator(json.loads(schemas.text(name)))
    raw = json.loads(document.to_json())
    assert check.is_valid(raw)
    assert not check.is_valid(raw | {"new_field": 1})
    assert not check.is_valid(raw | {"schema_version": "2"})


@pytest.mark.parametrize("name", NAMES)
def test_the_command_prints_the_file(name: schemas.Name) -> None:
    result = CliRunner().invoke(app, ["schema", name])
    assert (result.exit_code, result.stdout) == (0, schemas.text(name))


def test_an_unknown_name() -> None:
    assert CliRunner().invoke(app, ["schema", "sarif"]).exit_code == 2
