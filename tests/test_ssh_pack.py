from dataclasses import dataclass, field

import pytest

from pqlatte.builtin_packs.ssh_negotiation import (
    FORCED,
    PROFILES,
    SshPqKexPack,
    capability_evidence,
    pq_capability,
)
from pqlatte.engine import aggregate
from pqlatte.engines.openssh import KexResult
from pqlatte.evidence import EvidenceKind
from pqlatte.packs import RunContext, load_packs
from pqlatte.verdict import Verdict

MLKEM = "mlkem768x25519-sha256"
SNTRUP = "sntrup761x25519-sha512@openssh.com"
CLASSIC = "curve25519-sha256"


def kx(
    ok: bool, kex: str | None = None, refused: bool = False, server: tuple[str, ...] = ()
) -> KexResult:
    return KexResult(ok=ok, kex=kex, server_kex=server, refused=refused, transcript="")


@dataclass
class FakeEngine:
    answers: dict[tuple[str, ...], KexResult]
    name: str = "fake-ssh"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None
    calls: list[tuple[str, int, tuple[str, ...], float]] = field(default_factory=list)

    def key_exchange(
        self, host: str, port: int, kex: tuple[str, ...], timeout_s: float
    ) -> KexResult:
        self.calls.append((host, port, kex, timeout_s))
        return self.answers[kex]


def server(forced: KexResult, mlkem_first: KexResult, sntrup_first: KexResult) -> FakeEngine:
    return FakeEngine(
        {
            FORCED: forced,
            PROFILES["mlkem-first"]: mlkem_first,
            PROFILES["sntrup-first"]: sntrup_first,
        }
    )


def verdicts(engine: FakeEngine, target: str = "h") -> dict[str, Verdict]:
    pack = SshPqKexPack(lambda: engine)
    ctx = RunContext(target=target, peer_profiles=pack.default_profiles, timeout_s=2)
    return {f.peer_profile: f.verdict for f in pack.run(ctx)}


def test_modern_server_is_negotiated_for_both_orders() -> None:
    engine = server(kx(True, MLKEM), kx(True, MLKEM), kx(True, SNTRUP))
    assert set(verdicts(engine, "[::1]:2222").values()) == {Verdict.NEGOTIATED}
    assert engine.calls[0] == ("::1", 2222, FORCED, 2)


def test_mlkem_only_server_is_supported_for_sntrup_clients() -> None:
    engine = server(kx(True, MLKEM), kx(True, MLKEM), kx(True, CLASSIC))
    assert verdicts(engine) == {
        "mlkem-first": Verdict.NEGOTIATED,
        "sntrup-first": Verdict.SUPPORTED,
    }


def test_classical_server_is_absent() -> None:
    engine = server(kx(False, refused=True), kx(True, CLASSIC), kx(True, CLASSIC))
    assert set(verdicts(engine).values()) == {Verdict.ABSENT}
    assert engine.calls[0][1] == 22


def test_nist_curve_hybrid_no_default_client_offers_is_supported() -> None:
    listed = ("mlkem768nistp256-sha256", CLASSIC)
    forced = kx(False, refused=True, server=listed)
    assert pq_capability(forced) is True
    assert "lists mlkem768nistp256-sha256" in capability_evidence(forced, "e").summary
    engine = server(forced, kx(True, CLASSIC), kx(True, CLASSIC))
    assert set(verdicts(engine).values()) == {Verdict.SUPPORTED}


def test_host_key_mismatch_is_inconclusive_not_absent() -> None:
    engine = server(kx(False, server=(MLKEM,)), kx(True, CLASSIC), kx(False))
    findings = list(
        SshPqKexPack(lambda: engine).run(RunContext(target="h", peer_profiles=tuple(PROFILES)))
    )
    assert {f.verdict for f in findings} == {Verdict.INCONCLUSIVE}
    assert not aggregate(findings).complete


def test_supported_carries_forced_probe_and_server_list() -> None:
    engine = server(kx(True, MLKEM, server=(MLKEM, CLASSIC)), kx(True, MLKEM), kx(True, CLASSIC))
    pack = SshPqKexPack(lambda: engine)
    (f,) = pack.run(RunContext(target="h", peer_profiles=("sntrup-first",)))
    assert f.verdict is Verdict.SUPPORTED
    assert f.evidence[-1].data["server_kex"] == [MLKEM, CLASSIC]


def test_unknown_profile_is_rejected_before_any_exchange() -> None:
    engine = server(kx(True, MLKEM), kx(True, MLKEM), kx(True, MLKEM))
    with pytest.raises(ValueError, match="unknown peer profiles: pq-first"):
        list(SshPqKexPack(lambda: engine).run(RunContext(target="h", peer_profiles=("pq-first",))))
    assert engine.calls == []


def test_option_like_target_is_rejected() -> None:
    engine = server(kx(True, MLKEM), kx(True, MLKEM), kx(True, MLKEM))
    pack = SshPqKexPack(lambda: engine)
    with pytest.raises(ValueError, match="bad target"):
        list(pack.run(RunContext(target="-oProxyCommand=id", peer_profiles=("mlkem-first",))))


@pytest.mark.parametrize(
    ("r", "capable"),
    [(kx(True, MLKEM), True), (kx(False, refused=True), False), (kx(False), None)],
)
def test_pq_capability(r: KexResult, capable: bool | None) -> None:
    assert pq_capability(r) is capable


def test_capability_evidence_kinds() -> None:
    assert capability_evidence(kx(True, MLKEM), "e").kind is EvidenceKind.SELECTED_GROUP
    refused = capability_evidence(kx(False, refused=True), "e")
    assert refused.kind is EvidenceKind.ERROR
    assert "refused" in refused.summary


def test_profiles_offer_pq() -> None:
    assert PROFILES["mlkem-first"][0] == MLKEM
    assert PROFILES["sntrup-first"][0] == SNTRUP
    assert SshPqKexPack.default_profiles == ("mlkem-first", "sntrup-first")


def test_pack_is_registered_as_entry_point() -> None:
    assert load_packs().packs.get("ssh-pq-kex") is SshPqKexPack
