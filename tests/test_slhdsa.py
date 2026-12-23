"""The SLH-DSA checks against stand-ins that answer from the vectors themselves.

No SLH-DSA implementation runs here; the lab runs the pack against real ones.
"""

import hashlib
from typing import Any, cast

import pytest

from pqlatte import slhdsa
from pqlatte.builtin_packs._harness import level_digests
from pqlatte.builtin_packs.slhdsa_checks import SlhDsaChecksPack
from pqlatte.engines.harness import HarnessRefused
from pqlatte.engines.sig_harness import HarnessUnsupported, SigHarness, SigHello
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import Result, RunContext, load_packs
from pqlatte.slhdsa import SlhResult
from pqlatte.vuln import Severity, Vulnerability

SET = "SHA2-128s"
VERIFY = slhdsa.vectors(SET, "verify")
(VALID,) = (t for t in VERIFY if t["testPassed"])
SIGNATURE = bytes.fromhex(VALID["signature"])
(TOO_LARGE,) = (t for t in VERIFY if t["reason"].endswith("too large"))


@pytest.fixture(autouse=True)
def _signatures_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """The vectors hold only hashes of signatures, so the stand-in signs with a label."""
    for t in slhdsa.vectors(SET, "sign"):
        monkeypatch.setitem(t, "signatureSha256", hashlib.sha256(_label(t)).hexdigest())


def _label(t: dict[str, Any]) -> bytes:
    return f"signature {t['tcId']}".encode()


class Library:
    schemes = frozenset({"slh-dsa"})

    def __init__(self) -> None:
        self.keys = {t["sk"]: t["pk"] for t in slhdsa.vectors(SET, "sign")}

    def __enter__(self) -> "Library":
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def hello(self) -> SigHello:
        return SigHello(self.schemes, "fake")

    def keygen(self, name: str, seed: bytes) -> tuple[bytes, bytes]:
        (sk,) = (k for k in self.keys if k.startswith(seed.hex().upper()))
        return bytes.fromhex(self.keys[sk]), bytes.fromhex(sk)

    def sign(self, name: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        asked = (sk, msg, ctx, rnd)
        fields = ("sk", "message", "context", "additionalRandomness")
        (t,) = (
            t
            for t in slhdsa.vectors(SET, "sign")
            if tuple(bytes.fromhex(t[k]) for k in fields) == asked
        )
        return _label(t)

    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        return bool(sig == SIGNATURE and msg.hex().upper() == VALID["message"])


class AcceptsAll(Library):
    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        return True


class IgnoresTrailing(Library):
    """NIST's too large signature is a valid one of another message, plus a byte."""

    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        cut = sig[: len(SIGNATURE)].hex().upper()
        return cut == TOO_LARGE["signature"][:-2] or super().verify(name, pk, msg, ctx, sig)


class SkipsOneValue(Library):
    """Passes every vector by NIST, but never looks at hash value 100."""

    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        sig = sig[:1600] + SIGNATURE[1600:1616] + sig[1616:]
        return super().verify(name, pk, msg, ctx, sig)


class RefusesAll(Library):
    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        raise HarnessRefused("verify: no")


class WrongKeys(Library):
    def keygen(self, name: str, seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = super().keygen(name, seed)
        return pk[::-1], sk


class CannotSign(Library):
    def sign(self, name: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        raise HarnessRefused("sign: no")


class VerifyOnly(Library):
    def keygen(self, name: str, seed: bytes) -> tuple[bytes, bytes]:
        raise HarnessUnsupported("keygen: unsupported")


class SignOnly(Library):
    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        raise HarnessUnsupported("verify: unsupported")


class Nothing(VerifyOnly, SignOnly):
    pass


class MlDsaOnly(Library):
    schemes = frozenset({"ml-dsa"})


@pytest.mark.parametrize("name", slhdsa.SETS)
def test_vendored_vectors(name: str) -> None:
    n = slhdsa.SETS[name]
    verify, sign = slhdsa.vectors(name, "verify"), slhdsa.vectors(name, "sign")
    assert len(verify) == 7
    (valid,) = (t for t in verify if t["testPassed"])
    size = len(valid["signature"]) // 2
    assert size % n == 0  # hash values and nothing else
    others = {t["reason"]: len(t["signature"]) // 2 - size for t in verify if t is not valid}
    assert len(others) == 6
    assert others["invalid signature - too large"] > 0 > others["invalid signature - too small"]
    assert len(sign) == 4
    assert sum(t["additionalRandomness"] == "" for t in sign) == 2
    for t in sign:  # PK.seed and PK.root end the private key
        assert len(t["sk"]) == 8 * n
        assert t["sk"][4 * n :] == t["pk"]


def test_unknown_parameter_set() -> None:
    with pytest.raises(ValueError, match="unknown parameter set '44'"):
        slhdsa.vectors("44", "verify")


@pytest.mark.parametrize(
    ("library", "digest", "forgeable"),
    [
        (
            Library(),
            "passed verify=7 accepted=- refused=- tampered=491 unbound=- sign=4 failed=-",
            0,
        ),
        (
            SkipsOneValue(),
            "failed verify=7 accepted=- refused=- tampered=491 unbound=100 sign=4 failed=-",
            1,
        ),
        (
            VerifyOnly(),
            "passed verify=7 accepted=- refused=- tampered=491 unbound=- sign=unchecked failed=-",
            0,
        ),
        (
            SignOnly(),
            "passed verify=unchecked accepted=- refused=- tampered=unchecked unbound=-"
            " sign=4 failed=-",
            0,
        ),
    ],
)
def test_digest(library: Library, digest: str, forgeable: int) -> None:
    result = slhdsa.run(library, SET)
    assert slhdsa.digest(result) == digest
    assert result.forgeable == bool(forgeable)


def test_accepting_everything() -> None:
    result = slhdsa.run(AcceptsAll(), SET)
    assert result.accepted == tuple(t["tcId"] for t in VERIFY if not t["testPassed"])
    assert result.unbound == tuple(range(491))
    assert result.forgeable
    summary = slhdsa.to_evidence(result, "e").summary
    assert "6 invalid signatures accepted (tcId " in summary
    assert "491 of 491 hash values can be changed unnoticed (number 0,1,2,3,4,5,6,7,8,9,...)" in (
        summary
    )


def test_trailing_bytes_alone_are_not_a_forgery() -> None:
    result = slhdsa.run(IgnoresTrailing(), SET)
    assert (len(result.accepted), result.only_trailing, result.forgeable) == (1, True, False)
    assert not result.passed
    assert "1 signature with trailing bytes accepted" in slhdsa.to_evidence(result, "e").summary


def test_no_tampering_without_an_accepted_signature() -> None:
    result = slhdsa.run(RefusesAll(), SET)
    assert (result.refused, result.tampered) == ((VALID["tcId"],), None)
    summary = slhdsa.to_evidence(result, "e").summary
    assert "1 valid signature refused" in summary
    assert "hash values" not in summary


@pytest.mark.parametrize("library", [WrongKeys(), CannotSign()])
def test_wrong_keys_and_refused_signing_fail(library: Library) -> None:
    result = slhdsa.run(library, SET)
    assert result.sign_failed == tuple(t["tcId"] for t in slhdsa.vectors(SET, "sign"))
    assert "4 of 4 signing vectors failed" in slhdsa.to_evidence(result, "e").summary


def test_summaries() -> None:
    ev = slhdsa.to_evidence(slhdsa.run(Library(), SET), "e")
    assert ev.outcome is Outcome.PASSED
    assert ev.summary == (
        "SLH-DSA-SHA2-128s: all 7 verification vectors passed;"
        " a change in any of 491 hash values is refused; all 4 signing vectors passed"
    )
    assert slhdsa.to_evidence(slhdsa.run(SignOnly(), SET), "e").summary == (
        "SLH-DSA-SHA2-128s: verification not checked (unsupported by the harness);"
        " all 4 signing vectors passed"
    )
    assert slhdsa.to_evidence(slhdsa.run(VerifyOnly(), SET), "e").summary.endswith(
        "signing not checked (unsupported by the harness)"
    )


def pack(library: Library, *peers: str) -> list[Result]:
    def factory(argv: list[str], timeout_s: float) -> SigHarness:
        return cast(SigHarness, library)

    ctx = RunContext(target="sig-harness:x", peer_profiles=peers or (SET,))
    return list(SlhDsaChecksPack(factory).run(ctx))


@pytest.mark.parametrize(
    ("library", "severity"),
    [
        (AcceptsAll(), Severity.HIGH),
        (SkipsOneValue(), Severity.HIGH),
        (IgnoresTrailing(), Severity.MEDIUM),
        (RefusesAll(), Severity.MEDIUM),
        (WrongKeys(), Severity.MEDIUM),
    ],
)
def test_pack_severity(library: Library, severity: Severity) -> None:
    ev, vuln = pack(library)
    assert isinstance(ev, Evidence)
    assert ev.engine == "harness:fake"
    assert isinstance(vuln, Vulnerability)
    assert (vuln.id, vuln.severity) == ("slhdsa-checks", severity)
    assert vuln.title == "SLH-DSA fails its checks (SLH-DSA-SHA2-128s)"


def test_pack_passes_a_correct_library() -> None:
    (ev,) = pack(Library())
    assert isinstance(ev, Evidence)
    assert level_digests([ev])[SET].startswith("passed verify=7")


@pytest.mark.parametrize(
    ("library", "why"),
    [(MlDsaOnly(), "the harness has no slh-dsa"), (Nothing(), "neither signing nor verification")],
)
def test_pack_not_checked(library: Library, why: str) -> None:
    (ev,) = pack(library)
    assert isinstance(ev, Evidence)
    assert (ev.kind, ev.outcome) == (EvidenceKind.ERROR, Outcome.OBSERVED)
    assert ev.summary.startswith(f"SLH-DSA-SHA2-128s: not checked, {why}")
    assert level_digests([ev]) == {SET: "unchecked"}


def test_pack_rejects_unknown_profile() -> None:
    with pytest.raises(ValueError, match="unknown peer profiles: 44"):
        pack(Library(), "44")


def test_pack_is_registered() -> None:
    assert load_packs().packs["slhdsa-checks"] is SlhDsaChecksPack


def test_result_name() -> None:
    assert SlhResult(level="SHAKE-256f").name == "SLH-DSA-SHAKE-256f"
