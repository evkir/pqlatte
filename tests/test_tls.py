import pytest

from pqlatte.evidence import Evidence, EvidenceKind
from pqlatte.tls import PQ_GROUPS, Observation, Offer, classify, offer, parse_probe
from pqlatte.verdict import Verdict

PQ_FIRST = ("X25519MLKEM768", "X25519")
CLASSICAL_FIRST = ("X25519", "X25519MLKEM768")
CONTROL = ("X25519", "secp256r1")


def obs(
    offered: tuple[str, ...],
    ok: bool,
    group: str | None,
    hrr: bool = False,
    alert: str | None = None,
) -> Observation:
    return Observation(peer_profile="p", offered=offered, ok=ok, group=group, hrr=hrr, alert=alert)


@pytest.mark.parametrize(
    ("line", "ok", "group", "hrr"),
    [
        ("ok=1 group=X25519MLKEM768 hrr=0", True, "X25519MLKEM768", False),
        ("ok=1 group=X25519 hrr=1\n", True, "X25519", True),
        ("ok=0 group=- hrr=0", False, None, False),
    ],
)
def test_parse_probe(line: str, ok: bool, group: str | None, hrr: bool) -> None:
    o = parse_probe(line, "p", PQ_FIRST)
    assert (o.ok, o.group, o.hrr) == (ok, group, hrr)


@pytest.mark.parametrize("line", ["", "ok=2 group=x hrr=0", "ok=1 group= hrr=0", "junk"])
def test_parse_probe_rejects_garbage(line: str) -> None:
    with pytest.raises(ValueError, match="unparseable"):
        parse_probe(line, "p", PQ_FIRST)


def test_pq_groups_contain_hybrids() -> None:
    assert {"X25519MLKEM768", "SecP256r1MLKEM768"} <= PQ_GROUPS
    assert "X25519" not in PQ_GROUPS


def test_negotiated_with_and_without_hrr() -> None:
    f = classify("t", obs(PQ_FIRST, True, "X25519MLKEM768"), pq_capable=True)
    assert f.verdict is Verdict.NEGOTIATED
    assert f.evidence[0].kind is EvidenceKind.SELECTED_GROUP
    f = classify("t", obs(CLASSICAL_FIRST, True, "X25519MLKEM768", hrr=True), pq_capable=None)
    assert f.verdict is Verdict.NEGOTIATED
    assert "after HRR" in f.evidence[0].summary


def test_supported_not_negotiated() -> None:
    # The core gap: target can do PQ but accepts the classical keyshare.
    f = classify("t", obs(CLASSICAL_FIRST, True, "X25519"), pq_capable=True)
    assert f.verdict is Verdict.SUPPORTED


def test_absent() -> None:
    f = classify("t", obs(PQ_FIRST, True, "X25519", hrr=True), pq_capable=False)
    assert f.verdict is Verdict.ABSENT


def test_unknown_capability_is_inconclusive() -> None:
    f = classify("t", obs(CLASSICAL_FIRST, True, "X25519"), pq_capable=None)
    assert f.verdict is Verdict.INCONCLUSIVE
    assert f.reason is not None


def test_failed_handshake_is_inconclusive() -> None:
    f = classify("t", obs(PQ_FIRST, False, None), pq_capable=True)
    assert f.verdict is Verdict.INCONCLUSIVE
    assert f.evidence == ()


@pytest.mark.parametrize(
    ("capable", "verdict"),
    [(True, Verdict.SUPPORTED), (False, Verdict.ABSENT), (None, Verdict.INCONCLUSIVE)],
)
def test_a_refused_client_is_judged_by_what_the_server_can(
    capable: bool | None, verdict: Verdict
) -> None:
    f = classify("t", obs(PQ_FIRST, False, None, alert="handshake_failure"), pq_capable=capable)
    assert f.verdict is verdict
    assert f.reason is not None
    assert "refused this client (handshake_failure)" in f.reason
    if verdict is not Verdict.INCONCLUSIVE:
        assert f.evidence[0].kind is EvidenceKind.ERROR
        assert f.evidence[0].data["alert"] == "handshake_failure"


def test_an_alert_that_is_no_refusal_stays_inconclusive_and_is_named() -> None:
    f = classify("t", obs(PQ_FIRST, False, None, alert="internal_error"), pq_capable=False)
    assert f.verdict is Verdict.INCONCLUSIVE
    assert f.reason == "handshake did not complete (internal_error)"


def test_control_profile_is_rejected() -> None:
    with pytest.raises(ValueError, match="control"):
        classify("t", obs(CONTROL, True, "X25519"), pq_capable=True)


def test_capability_evidence_backs_supported_and_absent_only() -> None:
    probe = Evidence(kind=EvidenceKind.SELECTED_GROUP, engine="e", summary="forced ok")
    f = classify(
        "t", obs(CLASSICAL_FIRST, True, "X25519"), pq_capable=True, capability_evidence=probe
    )
    assert f.evidence[-1] is probe
    f = classify("t", obs(PQ_FIRST, True, "X25519"), pq_capable=False, capability_evidence=probe)
    assert f.evidence[-1] is probe
    f = classify(
        "t", obs(PQ_FIRST, True, "X25519MLKEM768"), pq_capable=True, capability_evidence=probe
    )
    assert probe not in f.evidence


def test_offer_defaults_to_one_key_share() -> None:
    assert offer("X25519MLKEM768", "X25519") == Offer(
        ("X25519MLKEM768", "X25519"), ("X25519MLKEM768",)
    )


@pytest.mark.parametrize("shares", [(), ("secp384r1",), ("X25519", "X25519MLKEM768")])
def test_offer_rejects_shares_a_client_cannot_send(shares: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match="key"):
        Offer(("X25519MLKEM768", "X25519"), shares)
