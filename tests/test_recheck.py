import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import recheck
from pqlatte.bench import Benchmark
from pqlatte.cbom import to_cbom
from pqlatte.cli import app
from pqlatte.discovery import Discovery
from pqlatte.report import Report, ScopeRef, to_sarif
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


def claim_more_than_shown(raw: dict[str, Any]) -> None:
    """Consistent in itself, but no test of an implementation is in the file."""
    run = next(r for r in raw["runs"] if r["verdict"])
    for finding in run["findings"]:
        finding["verdict"] = "verified"
        run["verdict"]["per_peer"][finding["peer_profile"]] = "verified"
    run["verdict"].update(floor="verified", ceiling="verified")


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (claim_more_than_shown, "verified needs"),
        (lambda r: r.update(note="trust me"), "note: Extra inputs"),
        (lambda r: r.pop("started_at"), "started_at: Field required"),
        (lambda r: r.update(schema_version="2"), "format version '2'"),
    ],
)
def test_a_report_that_breaks_the_rules_is_not_taken_for_another_format(
    checked: dict[str, Any], change: Callable[[dict[str, Any]], object], expected: str
) -> None:
    scan = checked["scan"]
    change(scan)
    with pytest.raises(recheck.Unreadable, match=expected):
        recheck.load(json.dumps(scan).encode())


def test_files_without_verdicts(checked: dict[str, Any]) -> None:
    report = Report.model_validate(checked["scan"])
    found = Discovery(
        started_at=report.started_at, scope=ScopeRef(name="s", sha256="0"), hosts=("192.0.2.1",)
    )
    speed = Benchmark(started_at=report.started_at, seconds=1, cpu="c", system="s", results=())
    others = [
        json.dumps(to_sarif(report)),
        json.dumps(to_cbom(report, {})),
        found.to_json(),
        speed.to_json(),
        "<html>",
        "[]",
        "[" * 100_000,
    ]
    assert [recheck.load(text.encode()) for text in others] == [None] * len(others)


def test_evidence_that_a_rule_cannot_read(checked: dict[str, Any]) -> None:
    for run in checked["scan"]["runs"]:
        for ev in run["checks"]:
            ev["data"] = {}
    assert any("claim bad" in p for p in problems(checked))
