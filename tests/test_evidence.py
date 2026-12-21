from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from pqlatte.evidence import IMPL_PROOF, Evidence, EvidenceKind, Finding, Outcome
from pqlatte.verdict import Verdict


def ev(kind: EvidenceKind, outcome: Outcome | None = None) -> Evidence:
    # Implementation checks default to a pass; everything else is an observation.
    if outcome is None:
        outcome = Outcome.PASSED if kind in IMPL_PROOF else Outcome.OBSERVED
    return Evidence(kind=kind, engine="test", summary=kind.value, outcome=outcome)


def finding(verdict: Verdict, *kinds: EvidenceKind, reason: str | None = None) -> Finding:
    return Finding(
        target="example.test:443",
        peer_profile="chrome-like",
        verdict=verdict,
        evidence=tuple(ev(k) for k in kinds),
        reason=reason,
    )


def test_evidence_is_frozen() -> None:
    e = ev(EvidenceKind.KAT)
    with pytest.raises(ValidationError):
        e.summary = "changed"  # type: ignore[misc]


def test_evidence_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Evidence(kind=EvidenceKind.KAT, engine="t", summary="s", bogus=1)  # type: ignore[call-arg]


def test_evidence_requires_aware_timestamp() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        Evidence(kind=EvidenceKind.KAT, engine="t", summary="s", observed_at=datetime(2026, 1, 1))


def test_evidence_normalizes_to_utc() -> None:
    cet = timezone(timedelta(hours=1))
    e = Evidence(
        kind=EvidenceKind.KAT,
        engine="t",
        summary="s",
        observed_at=datetime(2026, 12, 20, 19, 0, tzinfo=cet),
    )
    assert e.observed_at == datetime(2026, 12, 20, 18, 0, tzinfo=UTC)
    assert e.observed_at.tzinfo == UTC


@pytest.mark.parametrize("digest", ["abc", "G" * 64, "A" * 64])
def test_artifact_digest_format(digest: str) -> None:
    with pytest.raises(ValidationError):
        Evidence(kind=EvidenceKind.KAT, engine="t", summary="s", artifact_sha256=digest)


def test_inconclusive_needs_reason() -> None:
    with pytest.raises(ValidationError, match="reason"):
        finding(Verdict.INCONCLUSIVE)
    assert finding(Verdict.INCONCLUSIVE, reason="connection reset").reason


@pytest.mark.parametrize(
    "v", [Verdict.ABSENT, Verdict.SUPPORTED, Verdict.NEGOTIATED, Verdict.VERIFIED]
)
def test_conclusive_needs_evidence(v: Verdict) -> None:
    with pytest.raises(ValidationError, match="needs evidence"):
        finding(v)


def test_absent_and_supported_accept_any_evidence() -> None:
    assert finding(Verdict.ABSENT, EvidenceKind.ENGINE_LOG)
    assert finding(Verdict.SUPPORTED, EvidenceKind.ENGINE_LOG)


def test_negotiated_needs_wire_proof() -> None:
    with pytest.raises(ValidationError, match="wire proof"):
        finding(Verdict.NEGOTIATED, EvidenceKind.ENGINE_LOG)
    assert finding(Verdict.NEGOTIATED, EvidenceKind.SELECTED_GROUP)
    assert finding(Verdict.NEGOTIATED, EvidenceKind.HANDSHAKE_TRANSCRIPT)


def test_verified_needs_wire_and_impl_proof() -> None:
    with pytest.raises(ValidationError, match="wire proof"):
        finding(Verdict.VERIFIED, EvidenceKind.KAT)
    with pytest.raises(ValidationError, match="passed implementation check"):
        finding(Verdict.VERIFIED, EvidenceKind.SELECTED_GROUP)
    assert finding(Verdict.VERIFIED, EvidenceKind.SELECTED_GROUP, EvidenceKind.REJECTION)


def test_hello_retry_alone_is_not_wire_proof() -> None:
    # HRR shows the server asked for a group; it does not prove the handshake completed with it.
    with pytest.raises(ValidationError, match="wire proof"):
        finding(Verdict.NEGOTIATED, EvidenceKind.HELLO_RETRY)


def test_finding_roundtrips_json() -> None:
    f = finding(Verdict.VERIFIED, EvidenceKind.SELECTED_GROUP, EvidenceKind.KAT)
    assert Finding.model_validate_json(f.model_dump_json()) == f


def test_default_outcome_is_observed() -> None:
    assert Evidence(kind=EvidenceKind.KAT, engine="t", summary="s").outcome is Outcome.OBSERVED


def test_observed_impl_evidence_is_not_proof() -> None:
    # A KAT that was merely run, with no pass/fail, cannot back VERIFIED.
    with pytest.raises(ValidationError, match="passed implementation check"):
        Finding(
            target="t",
            peer_profile="p",
            verdict=Verdict.VERIFIED,
            evidence=(ev(EvidenceKind.SELECTED_GROUP), ev(EvidenceKind.KAT, Outcome.OBSERVED)),
        )


def test_failed_check_blocks_verified() -> None:
    # The wolfSSL CVE-2026-10097 case: wire proof plus a passing KAT, but
    # the rejection check failed. That must never be VERIFIED.
    evidence = (
        ev(EvidenceKind.SELECTED_GROUP),
        ev(EvidenceKind.KAT),
        ev(EvidenceKind.REJECTION, Outcome.FAILED),
    )
    with pytest.raises(ValidationError, match="failed check"):
        Finding(target="t", peer_profile="p", verdict=Verdict.VERIFIED, evidence=evidence)
    ok = Finding(target="t", peer_profile="p", verdict=Verdict.NEGOTIATED, evidence=evidence)
    assert ok.verdict is Verdict.NEGOTIATED


def test_failed_evidence_is_not_wire_proof() -> None:
    evidence = (ev(EvidenceKind.SELECTED_GROUP, Outcome.FAILED),)
    with pytest.raises(ValidationError, match="wire proof"):
        Finding(target="t", peer_profile="p", verdict=Verdict.NEGOTIATED, evidence=evidence)
