import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import recheck
from pqlatte.cli import app
from tests.test_claims_cli import BAD, GOOD, OPEN, claims, scope

__all__ = ["scope"]  # the fixture replaces the packs behind the claims
runner = CliRunner()


@pytest.fixture
def checked(tmp_path: Path) -> dict[str, Any]:
    out = tmp_path / "claims.json"
    source = claims(tmp_path, GOOD, BAD, OPEN)
    runner.invoke(app, ["claims", "check", source, "-f", "json", "-o", str(out)])
    raw: dict[str, Any] = json.loads(out.read_text())
    return raw


def problems(raw: dict[str, Any]) -> list[str]:
    report = recheck.load(json.dumps(raw).encode())
    assert report is not None
    return recheck.problems(report)


def test_untouched_reports_are_consistent(checked: dict[str, Any]) -> None:
    assert problems(checked) == []
    assert problems(checked["scan"]) == []


def by_id(raw: dict[str, Any], claim_id: str) -> dict[str, Any]:
    found: dict[str, Any] = next(r for r in raw["results"] if r["claim"]["id"] == claim_id)
    return found


def flip_claim(raw: dict[str, Any]) -> None:
    other = {"confirmed": "refuted", "refuted": "confirmed"}
    result = by_id(raw, "good")
    result["verdict"] = other[result["verdict"]]


def flip_range(raw: dict[str, Any]) -> None:
    run = next(r for r in raw["scan"]["runs"] if r["verdict"])
    now = run["verdict"]["floor"]
    run["verdict"]["floor"] = "absent" if now != "absent" else "negotiated"


def twice(raw: dict[str, Any]) -> None:
    run = next(r for r in raw["scan"]["runs"] if r["verdict"])
    run["findings"].append(run["findings"][0])


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (flip_claim, "claim good: the verdict does not follow"),
        (lambda r: by_id(r, "bad").update(reason="fine"), "claim bad: the verdict does not follow"),
        (flip_range, "the range does not follow from the findings"),
        (twice, "duplicate finding"),
        (lambda r: r.update(scan=None), "claim good: the scan behind it is not in the report"),
        (
            lambda r: r["scan"]["classical"].append(
                {"target": "h", "family": "RSA", "role": "certificate key", "algorithm": "x"}
            ),
            "the classical cryptography listed is not what the evidence shows",
        ),
    ],
)
def test_changes_are_found(
    checked: dict[str, Any], change: Callable[[dict[str, Any]], object], expected: str
) -> None:
    change(checked)
    assert any(expected in p for p in problems(checked)), problems(checked)


def test_evidence_that_a_rule_cannot_read(checked: dict[str, Any]) -> None:
    for run in checked["scan"]["runs"]:
        for ev in run["checks"]:
            ev["data"] = {}
    assert any("claim bad" in p for p in problems(checked))
