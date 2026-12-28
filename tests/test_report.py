import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from pydantic import JsonValue

from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.report import PackRun, Report, to_sarif
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text())
T0 = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)


def finding(target: str, peer: str, verdict: Verdict) -> Finding:
    if verdict is Verdict.INCONCLUSIVE:
        return Finding(target=target, peer_profile=peer, verdict=verdict, reason="timeout")
    data: dict[str, JsonValue] = {
        "offered": ["X25519"],
        "group": "X25519",
        "hrr": False,
        "ok": True,
    }
    ev = Evidence(kind=EvidenceKind.SELECTED_GROUP, engine="e", summary="s", data=data)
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
    with pytest.raises(ValueError, match="verdict, checks or an error"):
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


# --- implementation checks and vulnerabilities --------------------------------


def check(outcome: Outcome, summary: str = "ML-KEM-768: rejection") -> Evidence:
    return Evidence(kind=EvidenceKind.REJECTION, engine="h", summary=summary, outcome=outcome)


def vuln(target: str, severity: Severity = Severity.HIGH) -> Vulnerability:
    return Vulnerability(
        id="mlkem-implicit-rejection",
        title="ML-KEM implicit rejection bypass",
        target=target,
        severity=severity,
        evidence=(check(Outcome.FAILED, "ML-KEM-1024: broken"),),
    )


def kem_run(target: str, *items: Evidence | Vulnerability) -> PackRun:
    return PackRun.from_results("mlkem-implicit-rejection", "0.1.0", target, items)


def test_checks_only_run_has_no_verdict_and_is_never_below() -> None:
    r = kem_run("harness:x", check(Outcome.PASSED))
    assert (r.verdict, r.error, r.failed_checks) == (None, None, [])
    assert not r.below(Verdict.VERIFIED)


def test_failed_run_is_below() -> None:
    assert PackRun.failed("x", "1", "h", "boom").below(Verdict.ABSENT)


def test_results_are_split_by_type() -> None:
    f = finding("h", "p", Verdict.NEGOTIATED)
    r = PackRun.from_results("x", "1", "h", [f, check(Outcome.FAILED), vuln("h")])
    assert r.verdict is not None
    assert (len(r.findings), len(r.checks), len(r.vulnerabilities)) == (1, 1, 1)
    assert len(report(r).vulnerabilities) == 1


def test_nothing_produced_is_an_error() -> None:
    r = PackRun.from_results("x", "1", "h", [])
    assert r.error == "pack produced no findings or checks"


def test_vulnerability_must_match_the_run_target() -> None:
    with pytest.raises(ValueError, match="vulnerability target differs"):
        kem_run("a", check(Outcome.FAILED), vuln("b"))


def test_failed_run_cannot_carry_vulnerabilities() -> None:
    with pytest.raises(ValueError, match="cannot report vulnerabilities"):
        PackRun(pack="x", pack_version="1", target="h", error="e", vulnerabilities=(vuln("h"),))


def test_sarif_clean_implementation_passes() -> None:
    (res,) = sarif_results(report(kem_run("harness:x", check(Outcome.PASSED, "all rejected"))))
    assert (res["kind"], res["level"]) == ("pass", "none")
    assert res["message"]["text"] == "harness:x: all rejected"


def test_observed_only_checks_are_unchecked_and_open() -> None:
    r = kem_run("harness:x", check(Outcome.OBSERVED, "ML-KEM-512: not supported"))
    assert r.checks_state == "unchecked"
    (res,) = sarif_results(report(r))
    assert res["kind"] == "open"


def test_sarif_failed_check_without_vulnerability_stays_open() -> None:
    (res,) = sarif_results(report(kem_run("harness:x", check(Outcome.FAILED))))
    assert res["kind"] == "open"


@pytest.mark.parametrize(
    ("severity", "level"),
    [(Severity.CRITICAL, "error"), (Severity.MEDIUM, "warning"), (Severity.LOW, "note")],
)
def test_sarif_vulnerability(severity: Severity, level: str) -> None:
    r = kem_run(
        "harness:x", check(Outcome.FAILED, "ML-KEM-1024: broken"), vuln("harness:x", severity)
    )
    (res,) = sarif_results(report(r))
    assert (res["kind"], res["level"]) == ("fail", level)
    assert res["properties"]["vulnerability"] == "mlkem-implicit-rejection"
    assert "ML-KEM-1024: broken" in res["message"]["text"]


def test_sarif_keeps_the_verdict_next_to_vulnerabilities() -> None:
    f = finding("h", "p", Verdict.NEGOTIATED)
    r = PackRun.from_results("x", "1", "h", [f, check(Outcome.FAILED), vuln("h")])
    kinds = [x["kind"] for x in sarif_results(report(r))]
    assert kinds == ["pass", "fail"]
