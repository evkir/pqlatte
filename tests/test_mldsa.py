import sys
from collections.abc import Iterable
from pathlib import Path

import pytest

from pqlatte import mldsa
from pqlatte.builtin_packs._harness import level_digests
from pqlatte.builtin_packs.mldsa_wycheproof import MlDsaWycheproofPack
from pqlatte.engines.harness import HarnessRefused
from pqlatte.engines.sig_harness import HarnessUnsupported, SigHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.mldsa import SigResult
from pqlatte.packs import Result, RunContext, load_packs
from pqlatte.vuln import Severity, Vulnerability

REF = Path(__file__).parent / "fixtures" / "sig_harness_ref.py"
HINT = 18  # ML-DSA-44: "signature with a repeated hint"


def ref(mode: str) -> SigHarness:
    return SigHarness([sys.executable, str(REF), mode])


class Replay:
    """Answers from the vectors themselves, except where told to be wrong."""

    def __init__(self, accept: Iterable[int] = (), refuse: Iterable[int] = ()) -> None:
        accept, refuse = set(accept), set(refuse)
        self.valid = {
            (g["publicKey"], t["msg"], t.get("ctx", ""), t["sig"]): t["tcId"] in accept
            or (t["result"] == "valid" and t["tcId"] not in refuse)
            for g in mldsa.groups(44, "verify")
            for t in g["tests"]
        }
        self.keys = {g["privateSeed"]: g["publicKey"] for g in mldsa.groups(44, "sign_seed")}
        self.sigs = {
            (g["privateSeed"], t["msg"], t.get("ctx", ""), t.get("rnd", "00" * 32)): t["sig"]
            for g in mldsa.groups(44, "sign_seed")
            for t in g["tests"]
            if "msg" in t and t["result"] == "valid"
        }

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        if len(seed) != 32:
            raise HarnessRefused("keygen: seed length")
        return bytes.fromhex(self.keys[seed.hex()]), seed

    def sign(self, level: int, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        if len(ctx) > 255:
            raise HarnessRefused("sign: context length")
        return bytes.fromhex(self.sigs[sk.hex(), msg.hex(), ctx.hex(), rnd.hex()])

    def verify(self, level: int, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        return self.valid[pk.hex(), msg.hex(), ctx.hex(), sig.hex()]


@pytest.mark.parametrize(
    ("level", "verify", "sign"), [(44, 180, 86), (65, 210, 105), (87, 241, 96)]
)
def test_vendored_vectors(level: int, verify: int, sign: int) -> None:
    tests = [t for g in mldsa.groups(level, "verify") for t in g["tests"]]
    assert len(tests) == verify
    assert {t["result"] for t in tests} == {"valid", "invalid"}
    signing = [t for g in mldsa.groups(level, "sign_seed") for t in g["tests"]]
    assert len(signing) == sign


def test_vectors_reject_unknown_level() -> None:
    with pytest.raises(ValueError, match="unknown level 512"):
        mldsa.groups(512, "verify")


@pytest.mark.parametrize(("level", "count"), [(44, 180), (65, 210), (87, 241)])
def test_a_correct_library_passes_every_verification_vector(level: int, count: int) -> None:
    with ref("correct") as h:
        result = mldsa.run(h, level)
    assert mldsa.digest(result) == (
        f"passed verify={count} accepted=- refused=- sign=unchecked failed=-"
    )
    ev = mldsa.to_evidence(result, "e")
    assert ev.outcome is Outcome.PASSED
    assert ev.summary == (
        f"ML-DSA-{level}: all {count} verification vectors passed;"
        " signing not checked (unsupported by the harness)"
    )


def test_correct_signing_passes() -> None:
    result = mldsa.run(Replay(), 44)
    assert result == SigResult(level=44, verified=180, signed=78)
    assert mldsa.to_evidence(result, "e").summary.endswith("all 78 signing vectors passed")


def test_accepting_everything_fails_every_invalid_vector() -> None:
    with ref("accept-all") as h:
        result = mldsa.run(h, 44)
    invalid = [
        t["tcId"]
        for g in mldsa.groups(44, "verify")
        for t in g["tests"]
        if t["result"] == "invalid"
    ]
    assert list(result.accepted) == invalid
    assert not result.only_malleable
    assert f"{len(invalid)} invalid signatures accepted" in mldsa.to_evidence(result, "e").summary


def test_repeated_hint_is_malleability_and_a_refusal_is_kept_apart() -> None:
    """The two bugs of RustCrypto ml-dsa 0.1.0-rc.3, same test cases."""
    result = mldsa.run(Replay(accept=[HINT], refuse=[147]), 44)
    assert (result.accepted, result.refused, result.only_malleable) == ((HINT,), (147,), True)
    assert mldsa.to_evidence(result, "e").summary == (
        "ML-DSA-44: 1 badly encoded signature accepted (tcId 18);"
        " 1 valid signature refused (tcId 147); all 78 signing vectors passed"
    )


class WrongKey(Replay):
    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = super().keygen(level, seed)
        return pk[::-1], sk


class LongContext(Replay):
    def sign(self, level: int, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        return b"sig" if len(ctx) > 255 else super().sign(level, sk, msg, ctx, rnd)


def test_wrong_public_key_fails_signing() -> None:
    result = mldsa.run(WrongKey(), 44)
    assert len(result.sign_failed) == 75  # all but the 3 seeds of a wrong length, which are refused
    assert "75 of 78 signing vectors failed (tcId 1," in mldsa.to_evidence(result, "e").summary


def test_signing_with_an_overlong_context_fails() -> None:
    assert mldsa.run(LongContext(), 44).sign_failed == (5,)


def test_verification_may_be_unsupported() -> None:
    class SignOnly(Replay):
        def verify(self, level: int, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
            raise HarnessUnsupported("verify: unsupported")

    result = mldsa.run(SignOnly(), 44)
    assert mldsa.digest(result) == "passed verify=unchecked accepted=- refused=- sign=78 failed=-"
    assert "verification not checked" in mldsa.to_evidence(result, "e").summary


def pack(mode: str, *peers: str) -> list[Result]:
    def factory(argv: list[str], timeout_s: float) -> SigHarness:
        return SigHarness([sys.executable, str(REF), mode], timeout_s)

    ctx = RunContext(target="sig-harness:ref", peer_profiles=peers)
    return list(MlDsaWycheproofPack(factory).run(ctx))


def test_pack_forgery_is_high() -> None:
    ev, vuln = pack("accept-all", "44")
    assert isinstance(ev, Evidence)
    assert ev.engine == "harness:pyca-accept-all"
    assert isinstance(vuln, Vulnerability)
    assert (vuln.id, vuln.severity) == ("mldsa-wycheproof", Severity.HIGH)
    assert vuln.title == "ML-DSA fails Wycheproof vectors (ML-DSA-44)"


@pytest.mark.parametrize(
    "result",
    [
        SigResult(level=44, verified=180, accepted=(HINT,), only_malleable=True),
        SigResult(level=44, verified=180, refused=(147,)),
        SigResult(level=44, signed=78, sign_failed=(1,)),
    ],
)
def test_pack_everything_else_is_medium(result: SigResult) -> None:
    vuln = MlDsaWycheproofPack()._vulnerability("sig-harness:x", [mldsa.to_evidence(result, "e")])
    assert vuln.severity is Severity.MEDIUM


def test_pack_without_any_supported_request_is_not_checked() -> None:
    (ev,) = pack("nothing", "65")
    assert isinstance(ev, Evidence)
    assert (ev.kind, ev.outcome) == (EvidenceKind.ERROR, Outcome.OBSERVED)
    assert ev.summary.startswith("ML-DSA-65: not checked, neither signing")
    assert level_digests([ev]) == {"65": "unchecked"}


def test_level_digests() -> None:
    (ev,) = pack("correct", "44")
    assert isinstance(ev, Evidence)
    assert level_digests([ev])["44"].startswith("passed verify=180")


def test_pack_rejects_unknown_profile() -> None:
    with pytest.raises(ValueError, match="unknown peer profiles: 512"):
        pack("correct", "512")


def test_pack_is_registered() -> None:
    assert load_packs().packs["mldsa-wycheproof"] is MlDsaWycheproofPack
