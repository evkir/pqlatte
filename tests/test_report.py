import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.report import PackRun, Report, to_sarif
from pqlatte.verdict import Verdict

SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())
T0 = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)


def finding(target: str, peer: str, verdict: Verdict) -> Finding:
    if verdict is Verdict.INCONCLUSIVE:
        return Finding(target=target, peer_profile=peer, verdict=verdict, reason="timeout")
    ev = Evidence(kind=EvidenceKind.SELECTED_GROUP, engine="e", summary="s")
    return Finding(target=target, peer_profile=peer, verdict=verdict, evidence=(ev,))


def run(target: str, *verdicts: Verdict) -> PackRun:
    fs = [finding(target, f"p{i}", v) for i, v in enumerate(verdicts)]
    return PackRun.from_findings("tls-pq-negotiation", "0.1.0", target, fs)


def report(*runs: PackRun) -> Report:
    return Report(started_at=T0, finished_at=T0, runs=runs)


def sarif_results(rep: Report) -> list[dict[str, Any]]:
    doc = to_sarif(rep, {"tls-pq-negotiation": "summary"})
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    results: list[dict[str, Any]] = doc["runs"][0]["results"]
    return results


def test_run_aggregates_findings() -> None:
    r = run("h:1", Verdict.NEGOTIATED, Verdict.SUPPORTED)
    assert r.verdict is not None
    assert (r.verdict.floor, r.verdict.ceiling) == (Verdict.SUPPORTED, Verdict.NEGOTIATED)


def test_empty_run_is_an_error() -> None:
    r = PackRun.from_findings("x", "1", "h", [])
    assert r.error == "pack produced no findings"


def test_run_needs_exactly_one_of_verdict_and_error() -> None:
    with pytest.raises(ValueError, match="either a verdict or an error"):
        PackRun(pack="x", pack_version="1", target="h")


def test_run_rejects_foreign_findings() -> None:
    good = run("a", Verdict.ABSENT)
    with pytest.raises(ValueError, match="target differs"):
        PackRun(
            pack="x",
            pack_version="1",
            target="b",
            findings=good.findings,
            verdict=good.verdict,
        )


@pytest.mark.parametrize(
    ("verdicts", "threshold", "below"),
    [
        ((Verdict.NEGOTIATED, Verdict.NEGOTIATED), Verdict.NEGOTIATED, False),
        ((Verdict.NEGOTIATED, Verdict.SUPPORTED), Verdict.NEGOTIATED, True),
        ((Verdict.NEGOTIATED, Verdict.SUPPORTED), Verdict.SUPPORTED, False),
        ((Verdict.NEGOTIATED, Verdict.INCONCLUSIVE), Verdict.SUPPORTED, True),
    ],
)
def test_below(verdicts: tuple[Verdict, ...], threshold: Verdict, below: bool) -> None:
    assert run("h", *verdicts).below(threshold) is below


def test_failed_run_is_below_any_threshold() -> None:
    assert PackRun.failed("x", "1", "h", "boom").below(Verdict.ABSENT)


def test_json_round_trip() -> None:
    rep = report(run("h:1", Verdict.NEGOTIATED), PackRun.failed("x", "1", "h:2", "boom"))
    back = Report.model_validate_json(rep.to_json())
    assert back == rep
    assert [r.target for r in back.errors] == ["h:2"]
    assert json.loads(rep.to_json())["schema_version"] == "1"


@pytest.mark.parametrize(
    ("verdicts", "kind", "level"),
    [
        ((Verdict.ABSENT, Verdict.NEGOTIATED), "fail", "error"),
        ((Verdict.SUPPORTED, Verdict.NEGOTIATED), "fail", "warning"),
        ((Verdict.NEGOTIATED, Verdict.NEGOTIATED), "pass", "none"),
        ((Verdict.NEGOTIATED, Verdict.INCONCLUSIVE), "open", "none"),
        ((Verdict.INCONCLUSIVE,), "open", "none"),
    ],
)
def test_sarif_kind_and_level(verdicts: tuple[Verdict, ...], kind: str, level: str) -> None:
    (res,) = sarif_results(report(run("h:443", *verdicts)))
    assert (res["kind"], res["level"]) == (kind, level)
    assert res["locations"][0]["logicalLocations"][0]["name"] == "h:443"


def test_sarif_message_and_properties() -> None:
    (res,) = sarif_results(report(run("h:443", Verdict.SUPPORTED, Verdict.NEGOTIATED)))
    assert res["message"]["text"] == "h:443: supported..negotiated (p0=supported, p1=negotiated)"
    assert res["properties"]["perPeer"] == {"p0": "supported", "p1": "negotiated"}


def test_sarif_failed_run_and_invocation() -> None:
    rep = report(PackRun.failed("tls-pq-negotiation", "0.1.0", "h", "EngineUnavailable: x"))
    doc = to_sarif(rep)
    jsonschema.Draft4Validator(SCHEMA).validate(doc)
    (res,) = doc["runs"][0]["results"]
    assert res["kind"] == "open"
    assert "EngineUnavailable" in res["message"]["text"]
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert inv["startTimeUtc"] == "2026-12-21T10:00:00Z"
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] == "tls-pq-negotiation"


def test_sarif_empty_report_is_valid() -> None:
    assert sarif_results(report()) == []
