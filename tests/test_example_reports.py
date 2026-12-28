"""The genuine and forged reports in examples/reports, for programs that read reports."""

import json
import runpy
from pathlib import Path
from typing import Any

import pytest

from pqlatte import recheck, schemas
from pqlatte.claim_checks import ClaimsReport
from pqlatte.report import Report
from tests.conftest import validator

ROOT = Path(__file__).parents[1]
FOLDER = ROOT / "examples" / "reports"
CASES: list[dict[str, Any]] = json.loads((FOLDER / "expected.json").read_text("utf-8"))


def test_the_files_are_those_of_the_tool() -> None:
    made: dict[str, str] = runpy.run_path(str(ROOT / "tools" / "example_reports.py"))["build"]()
    assert {n: (FOLDER / n).read_text("utf-8") for n in made} == made, (
        "run python tools/example_reports.py"
    )
    listed = {c["file"] for c in CASES} | {"expected.json"}
    assert listed == {p.name for p in FOLDER.glob("*.json")}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["file"].removesuffix(".json"))
def test_a_report_is_judged_as_expected(case: dict[str, Any]) -> None:
    data = (FOLDER / case["file"]).read_bytes()
    raw = json.loads(data)
    name = schemas.Name.CLAIMS if "claims_sha256" in raw else schemas.Name.SCAN
    assert validator(name).is_valid(raw) is (case["noticed_by"] != "schema")
    if case["noticed_by"] == "schema":
        with pytest.raises(recheck.Unreadable):
            recheck.load(data)
        return
    report = recheck.load(data)
    assert isinstance(report, Report | ClaimsReport)
    assert bool(recheck.problems(report)) is (case["noticed_by"] == "verdicts")
    if name is schemas.Name.SCAN:
        assert validator(schemas.Name.EVIDENCE).is_valid(raw)
