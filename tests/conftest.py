"""Every JSON file that any test makes PQLatte write is checked against its schema."""

import json
from functools import cache

import jsonschema
import pytest

from pqlatte import schemas
from pqlatte.formats import Document


@cache
def validator(model: type[Document]) -> jsonschema.Draft202012Validator:
    name = next(n for n, m in schemas.MODELS.items() if m is model)
    return jsonschema.Draft202012Validator(json.loads(schemas.text(name)))


@pytest.fixture(autouse=True)
def written_files_match_their_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    write = Document.to_json

    def checked(self: Document) -> str:
        text = write(self)
        validator(type(self)).validate(json.loads(text))
        return text

    monkeypatch.setattr(Document, "to_json", checked)
