import pytest

from pqlatte.engine import aggregate, aggregate_all
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.verdict import Verdict

WIRE = Evidence(kind=EvidenceKind.SELECTED_GROUP, engine="t", summary="X25519MLKEM768")
IMPL = Evidence(
    kind=EvidenceKind.REJECTION, engine="t", summary="FO reject ok", outcome=Outcome.PASSED
)
LOG = Evidence(kind=EvidenceKind.ENGINE_LOG, engine="t", summary="log")


def f(peer: str, v: Verdict, target: str = "a.test:443") -> Finding:
    if v is Verdict.INCONCLUSIVE:
        return Finding(target=target, peer_profile=peer, verdict=v, reason="timeout")
    ev = {
        Verdict.ABSENT: (LOG,),
        Verdict.SUPPORTED: (LOG,),
        Verdict.NEGOTIATED: (WIRE,),
        Verdict.VERIFIED: (WIRE, IMPL),
    }[v]
    return Finding(target=target, peer_profile=peer, verdict=v, evidence=ev)


def test_single_peer() -> None:
    tv = aggregate([f("chrome", Verdict.NEGOTIATED)])
    assert (tv.floor, tv.ceiling, tv.complete) == (Verdict.NEGOTIATED, Verdict.NEGOTIATED, True)


def test_range_across_peers() -> None:
    # Classic gap from the research: browser gets PQ, older client silently falls back.
    tv = aggregate([f("chrome", Verdict.NEGOTIATED), f("openssl-3.0", Verdict.ABSENT)])
    assert tv.floor is Verdict.ABSENT
    assert tv.ceiling is Verdict.NEGOTIATED
    assert tv.complete


def test_inconclusive_peer_marks_incomplete_but_not_floor() -> None:
    tv = aggregate([f("chrome", Verdict.VERIFIED), f("ssh-10", Verdict.INCONCLUSIVE)])
    assert tv.floor is Verdict.VERIFIED
    assert tv.ceiling is Verdict.VERIFIED
    assert not tv.complete
    assert tv.per_peer["ssh-10"] is Verdict.INCONCLUSIVE


def test_all_inconclusive() -> None:
    tv = aggregate([f("a", Verdict.INCONCLUSIVE), f("b", Verdict.INCONCLUSIVE)])
    assert tv.floor is tv.ceiling is Verdict.INCONCLUSIVE
    assert not tv.complete


def test_empty_rejected() -> None:
    with pytest.raises(ValueError, match="no findings"):
        aggregate([])


def test_mixed_targets_rejected() -> None:
    with pytest.raises(ValueError, match="several targets"):
        aggregate([f("a", Verdict.ABSENT, "x:443"), f("b", Verdict.ABSENT, "y:443")])


def test_duplicate_peer_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        aggregate([f("a", Verdict.ABSENT), f("a", Verdict.NEGOTIATED)])


def test_aggregate_all_groups_and_sorts() -> None:
    out = aggregate_all(
        [
            f("a", Verdict.ABSENT, "z:443"),
            f("a", Verdict.NEGOTIATED, "b:443"),
            f("b", Verdict.SUPPORTED, "z:443"),
        ]
    )
    assert list(out) == ["b:443", "z:443"]
    assert out["z:443"].floor is Verdict.ABSENT
    assert out["z:443"].ceiling is Verdict.SUPPORTED


def test_target_verdict_serializes() -> None:
    tv = aggregate([f("chrome", Verdict.NEGOTIATED), f("old", Verdict.ABSENT)])
    data = tv.model_dump(mode="json")
    assert data["floor"] == "absent"
    assert data["per_peer"] == {"chrome": "negotiated", "old": "absent"}
