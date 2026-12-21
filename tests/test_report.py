import json
from datetime import UTC, datetime

import pytest

from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.report import PackRun, Report
from pqlatte.verdict import Verdict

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
