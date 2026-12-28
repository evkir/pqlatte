"""Every JSON file that any test makes PQLatte write is checked against its schema, and all
evidence of the built-in packs against the shapes they declare and the verdicts drawn from it.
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
from pqlatte.recheck import run_problems
from pqlatte.report import PackRun


@cache
def validator(name: schemas.Name) -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(json.loads(schemas.text(name)))


@pytest.fixture(autouse=True)
def written_files_match_their_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    write = Document.to_json

    def checked(self: Document) -> str:
        text = write(self)
        name = next(n for n, m in schemas.MODELS.items() if m is type(self))
        validator(name).validate(json.loads(text))
        if name is schemas.Name.SCAN:
            validator(schemas.Name.EVIDENCE).validate(json.loads(text))
        return text

    monkeypatch.setattr(Document, "to_json", checked)


def _watched(
    pack: type[AttackPack], run: Callable[..., Iterable[Result]]
) -> Callable[..., Iterator[Result]]:
    def watched(self: AttackPack, ctx: RunContext) -> Iterator[Result]:
        results = []
        for result in run(self, ctx):
            for ev in [result] if isinstance(result, Evidence) else result.evidence:
                assert shape_of(pack, ev.data), f"{pack.info.name}: undeclared data {ev.data}"
            results.append(result)
            yield result
        info = pack.info
        assert not run_problems(PackRun.from_results(info.name, info.version, ctx.target, results))

    return watched


@pytest.fixture(autouse=True)
def evidence_has_a_declared_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    for pack in SHAPES:
        monkeypatch.setattr(pack, "run", _watched(pack, pack.run))
