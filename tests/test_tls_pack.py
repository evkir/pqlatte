from dataclasses import dataclass, field

import pytest

from pqlatte.builtin_packs.tls_negotiation import (
    DEFAULT_PORT,
    FORCED,
    GENERIC,
    PROFILES,
    TlsPqNegotiationPack,
    capability_evidence,
    parse_target,
    pq_capability,
)
from pqlatte.clients import CLIENTS
from pqlatte.engine import aggregate
from pqlatte.engines.openssl import Handshake
from pqlatte.evidence import EvidenceKind
from pqlatte.packs import RunContext, load_packs
from pqlatte.tls import PQ_GROUPS, Offer
from pqlatte.verdict import Verdict

PQ = "X25519MLKEM768"


def hs(
    ok: bool, group: str | None = None, hrr: bool = False, alert: str | None = None
) -> Handshake:
    return Handshake(ok=ok, group=group, hrr=hrr, peer_alert=alert, transcript="")


@dataclass
class FakeEngine:
    """Answers by offered group list; records every call."""

    answers: dict[Offer, Handshake]
    name: str = "fake-tls"
    addresses: tuple[str, ...] = ()
    calls: list[tuple[str, int, Offer, float]] = field(default_factory=list)

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        self.calls.append((host, port, offer, timeout_s))
        return self.answers[offer]


def run(engine: FakeEngine, target: str = "example.test:8443") -> dict[str, Verdict]:
    pack = TlsPqNegotiationPack(lambda: engine)
    ctx = RunContext(target=target, peer_profiles=tuple(GENERIC), timeout_s=3)
    return {f.peer_profile: f.verdict for f in pack.run(ctx)}


def server(
    forced: Handshake,
    pq_first: Handshake,
    classical_first: Handshake,
    nist_pq_first: Handshake | None = None,
) -> FakeEngine:
    """nist-pq-first answers like pq-first unless given."""
    return FakeEngine(
        {
            FORCED: forced,
            GENERIC["pq-first"]: pq_first,
            GENERIC["classical-first"]: classical_first,
            GENERIC["nist-pq-first"]: nist_pq_first or pq_first,
        }
    )


def test_pq_preferring_server_is_negotiated_for_both_orders() -> None:
    engine = server(hs(True, PQ), hs(True, PQ), hs(True, PQ, hrr=True))
    assert set(run(engine).values()) == {Verdict.NEGOTIATED}
    assert engine.calls[0] == ("example.test", 8443, FORCED, 3)


def test_flat_preference_is_supported_not_negotiated() -> None:
    engine = server(hs(True, PQ), hs(True, PQ), hs(True, "X25519"))
    verdicts = run(engine)
    assert verdicts == {
        "pq-first": Verdict.NEGOTIATED,
        "classical-first": Verdict.SUPPORTED,
        "nist-pq-first": Verdict.NEGOTIATED,
    }


def test_supported_finding_carries_the_forced_probe() -> None:
    engine = server(hs(True, PQ), hs(True, PQ), hs(True, "X25519"))
    pack = TlsPqNegotiationPack(lambda: engine)
    ctx = RunContext(target="h", peer_profiles=("classical-first",))
    (finding,) = pack.run(ctx)
    assert finding.verdict is Verdict.SUPPORTED
    assert [e.data["group"] for e in finding.evidence] == ["X25519", PQ]


def test_forced_probe_offers_every_pq_group() -> None:
    assert set(FORCED.groups) == PQ_GROUPS
    assert len(FORCED.groups) == len(PQ_GROUPS)


def test_nist_hybrid_only_server_is_not_absent() -> None:
    # Regression: SecP256r1MLKEM768:P-256:X25519 was reported ABSENT when the
    # forced probe offered X25519MLKEM768 alone.
    p256_hybrid = hs(True, "SecP256r1MLKEM768", hrr=True)
    engine = server(p256_hybrid, hs(True, "X25519", hrr=True), hs(True, "X25519"), p256_hybrid)
    verdict = aggregate(
        TlsPqNegotiationPack(lambda: engine).run(
            RunContext(target="h", peer_profiles=tuple(GENERIC))
        )
    )
    assert (verdict.floor, verdict.ceiling, verdict.complete) == (
        Verdict.SUPPORTED,
        Verdict.NEGOTIATED,
        True,
    )


def test_classical_server_is_absent() -> None:
    refused = hs(False, alert="handshake_failure")
    engine = server(refused, hs(True, "X25519", hrr=True), hs(True, "X25519"))
    assert set(run(engine).values()) == {Verdict.ABSENT}


def test_unreachable_target_is_inconclusive_not_absent() -> None:
    down = hs(False)
    engine = server(down, down, down)
    findings = list(
        TlsPqNegotiationPack(lambda: engine).run(
            RunContext(target="h", peer_profiles=tuple(GENERIC))
        )
    )
    assert {f.verdict for f in findings} == {Verdict.INCONCLUSIVE}
    assert not aggregate(findings).complete


def test_unknown_capability_with_classical_selection_is_inconclusive() -> None:
    engine = server(hs(False, alert="internal_error"), hs(True, PQ), hs(True, "X25519"))
    verdicts = run(engine)
    assert verdicts["classical-first"] is Verdict.INCONCLUSIVE


def test_unknown_profile_is_rejected_before_any_handshake() -> None:
    engine = server(hs(True, PQ), hs(True, PQ), hs(True, PQ))
    pack = TlsPqNegotiationPack(lambda: engine)
    with pytest.raises(ValueError, match="unknown peer profiles: nope"):
        list(pack.run(RunContext(target="h", peer_profiles=("pq-first", "nope"))))
    assert engine.calls == []


@pytest.mark.parametrize(
    ("hs_", "capable"),
    [
        (hs(True, PQ), True),
        (hs(False, alert="handshake_failure"), False),
        (hs(False, alert="insufficient_security"), False),
        (hs(False, alert="internal_error"), None),
        (hs(False), None),
    ],
)
def test_pq_capability(hs_: Handshake, capable: bool | None) -> None:
    assert pq_capability(hs_) is capable


def test_capability_evidence_kinds() -> None:
    ok = capability_evidence(hs(True, PQ), "e")
    refused = capability_evidence(hs(False, alert="handshake_failure"), "e")
    assert ok.kind is EvidenceKind.SELECTED_GROUP
    assert refused.kind is EvidenceKind.ERROR
    assert "handshake_failure" in refused.summary


@pytest.mark.parametrize(
    ("target", "parsed"),
    [
        ("example.com", ("example.com", DEFAULT_PORT)),
        ("example.com:8443", ("example.com", 8443)),
        ("10.0.0.1:443", ("10.0.0.1", 443)),
        ("[::1]:4433", ("::1", 4433)),
        ("[::1]", ("::1", DEFAULT_PORT)),
        ("2001:db8::1", ("2001:db8::1", DEFAULT_PORT)),
    ],
)
def test_parse_target(target: str, parsed: tuple[str, int]) -> None:
    assert parse_target(target) == parsed


@pytest.mark.parametrize(
    "target", [":443", "h:0", "h:65536", "h:x", "[::1", "[::1]x", "[]:1", "2001:db8::zz"]
)
def test_parse_target_rejects(target: str) -> None:
    with pytest.raises(ValueError, match="bad"):
        parse_target(target)


def test_pack_is_registered_as_entry_point() -> None:
    reg = load_packs()
    assert reg.packs.get("tls-pq-negotiation") is TlsPqNegotiationPack


def test_default_profiles_are_generic_orders_plus_real_clients() -> None:
    assert TlsPqNegotiationPack.default_profiles == (*GENERIC, *CLIENTS)
    assert not GENERIC.keys() & CLIENTS.keys()


def test_key_shares_reach_the_evidence() -> None:
    offer = CLIENTS["go-1.26.12"].offer
    engine = FakeEngine({FORCED: hs(True, PQ), offer: hs(True, "secp384r1")})
    ctx = RunContext(target="h", peer_profiles=("go-1.26.12",))
    (finding,) = TlsPqNegotiationPack(lambda: engine).run(ctx)
    assert finding.verdict is Verdict.SUPPORTED
    assert finding.evidence[0].data["key_shares"] == ["X25519MLKEM768", "secp384r1"]


def test_every_profile_offers_pq_and_nist_fallbacks() -> None:
    # A profile without the NIST curves never reaches a P-256/P-384-only server.
    for offer in PROFILES.values():
        assert set(offer.groups) & PQ_GROUPS
        assert {"secp256r1", "secp384r1"} <= set(offer.groups)


def test_nist_profile_key_shares_a_nist_hybrid() -> None:
    assert GENERIC["nist-pq-first"].key_shares == ("SecP256r1MLKEM768",)
    assert "SecP384r1MLKEM1024" in GENERIC["nist-pq-first"].groups
