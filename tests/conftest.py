"""Every JSON file that any test makes PQLatte write is checked against its schema, and all
evidence of the built-in packs against the shapes they declare.
"""

import json
from collections.abc import Callable, Iterable, Iterator
from functools import cache

import jsonschema
import pytest

from pqlatte import schemas
from pqlatte.evidence import Evidence
from pqlatte.evidence_data import SHAPES, shape_of
from pqlatte.formats import Document
from pqlatte.packs import AttackPack, Result, RunContext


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


def _watched(
    pack: type[AttackPack], run: Callable[..., Iterable[Result]]
) -> Callable[..., Iterator[Result]]:
    def watched(self: AttackPack, ctx: RunContext) -> Iterator[Result]:
        for result in run(self, ctx):
            for ev in [result] if isinstance(result, Evidence) else result.evidence:
                assert shape_of(pack, ev.data), f"{pack.info.name}: undeclared data {ev.data}"
            yield result

    return watched


@pytest.fixture(autouse=True)
def evidence_has_a_declared_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    for pack in SHAPES:
        monkeypatch.setattr(pack, "run", _watched(pack, pack.run))
