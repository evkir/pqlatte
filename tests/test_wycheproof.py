import sys
from pathlib import Path

import pytest

from pqlatte import fo, wycheproof
from pqlatte.builtin_packs._harness import level_digests
from pqlatte.builtin_packs.kem_wycheproof import KemWycheproofPack
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import Result, RunContext, load_packs
from pqlatte.vuln import Severity, Vulnerability
from pqlatte.wycheproof import KatResult

REF = Path(__file__).parent / "fixtures" / "kem_harness_ref.py"


def ref(mode: str) -> KemHarness:
    return KemHarness([sys.executable, str(REF), mode])


@pytest.mark.parametrize(
    ("level", "count", "malleable"), [(512, 200, 7), (768, 201, 8), (1024, 202, 9)]
)
def test_vendored_vectors(level: int, count: int, malleable: int) -> None:
    tests = wycheproof.vectors(level)
    assert len(tests) == count
    assert {t["result"] for t in tests} == {"valid", "invalid"}
    assert sum("MalleableCiphertext" in t["flags"] for t in tests) == malleable


def test_vectors_reject_unknown_level() -> None:
    with pytest.raises(ValueError, match="unknown level"):
        wycheproof.vectors(256)


def test_correct_implementation_passes_all_768_vectors() -> None:
    with ref("correct") as h:
        result = wycheproof.run(h, 768)
    assert result.passed
    assert wycheproof.digest(result) == "passed total=201 failed=- rejection=0"


def test_skipped_rejection_fails_the_rejection_vectors() -> None:
    with ref("skip-rejection") as h:
        result = wycheproof.run(h, 768)
    assert not result.passed
    assert len(result.rejection_failed) == 9  # 8 MalleableCiphertext + Strcmp
    ev = wycheproof.to_evidence(result, "ref")
    assert ev.outcome is Outcome.FAILED
    assert "9 of them implicit-rejection vectors" in ev.summary


@pytest.mark.parametrize(("level", "count"), [(512, 261), (768, 265), (1024, 269)])
def test_vendored_encapsulation_vectors(level: int, count: int) -> None:
    tests = wycheproof.encaps_vectors(level)
    assert len(tests) == count
    assert sum("ModulusOverflow" in t.get("flags", ()) for t in tests) == level // 64


def test_correct_implementation_passes_all_encapsulation_vectors() -> None:
    with ref("correct") as h:
        result = wycheproof.run_encaps(h, 512)
    ev = wycheproof.to_evidence(result, "ref")
    assert ev.outcome is Outcome.PASSED
    assert ev.summary == "ML-KEM-512: all 261 Wycheproof encapsulation vectors passed"


def test_encapsulating_to_a_malformed_key_fails() -> None:
    class Unchecked(Lenient):
        def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
            return b"c", b"k"

    with ref("correct") as h:
        result = wycheproof.run_encaps(Unchecked(h), 512)
    assert len(result.failed) == 261  # malformed keys taken, and wrong answers to the others
    summary = wycheproof.to_evidence(result, "ref").summary
    assert "261 of 261 Wycheproof encapsulation vectors failed" in summary


class Lenient:
    """Accepts any seed and any ciphertext length: invalid vectors must fail."""

    def __init__(self, inner: KemHarness) -> None:
        self.inner = inner

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        return self.inner.keygen(level, (seed * 64)[:64])

    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        raise NotImplementedError

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        size = fo.CIPHERTEXT_BYTES[level]
        return self.inner.decaps(level, dk, (c + bytes(size))[:size])


def test_accepting_malformed_input_fails() -> None:
    with ref("correct") as h:
        result = wycheproof.run(Lenient(h), 512)
    invalid = {t["tcId"] for t in wycheproof.vectors(512) if t["result"] == "invalid"}
    assert set(result.failed) == invalid
    assert not result.rejection_failed


@pytest.mark.parametrize(
    ("result", "text"),
    [
        (KatResult(level=512, total=200), "ML-KEM-512: all 200 Wycheproof vectors passed"),
        (
            KatResult(level=512, total=200, failed=tuple(range(12))),
            "12 of 200 Wycheproof vectors failed (tcId 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, ...)",
        ),
        (KatResult(level=512, total=0), "0 of 0 Wycheproof vectors failed (tcId )"),
    ],
)
def test_evidence_summary(result: KatResult, text: str) -> None:
    assert text in wycheproof.to_evidence(result, "e").summary


def pack(mode: str, *peers: str) -> list[Result]:
    def factory(argv: list[str], timeout_s: float) -> KemHarness:
        return KemHarness([sys.executable, str(REF), mode], timeout_s)

    ctx = RunContext(target="harness:ref", peer_profiles=peers)
    return list(KemWycheproofPack(factory).run(ctx))


def test_pack_high_vulnerability_on_rejection_failure() -> None:
    results = pack("skip-rejection", "768")
    vuln = results[-1]
    assert isinstance(vuln, Vulnerability)
    assert (vuln.id, vuln.severity) == ("mlkem-wycheproof", Severity.HIGH)
    assert vuln.title == "ML-KEM fails Wycheproof vectors (ML-KEM-768)"


def test_pack_medium_vulnerability_without_rejection_failure() -> None:
    failed = wycheproof.to_evidence(KatResult(level=512, total=200, failed=(3,)), "e")
    vuln = KemWycheproofPack().vulnerability("harness:x", fo.Scheme.MLKEM, [failed])
    assert vuln.severity is Severity.MEDIUM


class KyberHello(KemHarness):
    def __init__(self, argv: list[str], timeout_s: float = 10.0) -> None:
        super().__init__(
            ["/bin/sh", "-c", "read x; echo 'pqlatte-kem-harness/1 scheme=kyber-r3 impl=k'"],
            timeout_s,
        )


def test_kyber_harness_is_not_checked() -> None:
    (ev,) = KemWycheproofPack(KyberHello).run(
        RunContext(target="harness:k", peer_profiles=("768",))
    )
    assert isinstance(ev, Evidence)
    assert ev.outcome is Outcome.OBSERVED
    assert ev.summary == "Kyber-768: not checked, mlkem-wycheproof needs ML-KEM"


class No512(KemHarness):
    def __init__(self, argv: list[str], timeout_s: float = 10.0) -> None:
        super().__init__([sys.executable, str(REF), "correct"], timeout_s)

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        # The reference has no ML-KEM-256, so it refuses like a library without this level.
        return super().keygen(256 if level == 512 else level, seed)


def test_a_level_the_library_lacks_is_not_checked_and_no_vulnerability() -> None:
    results = list(
        KemWycheproofPack(No512).run(RunContext(target="harness:x", peer_profiles=("512", "768")))
    )
    assert all(isinstance(r, Evidence) for r in results)
    missing, present = results
    assert isinstance(missing, Evidence)
    assert missing.outcome is Outcome.OBSERVED
    assert missing.summary == "ML-KEM-512: not checked, harness refused: keygen: KeyError"
    assert isinstance(present, Evidence)
    assert present.outcome is Outcome.PASSED


def test_level_digests_cover_every_check_kind() -> None:
    kat = wycheproof.to_evidence(KatResult(level=1024, total=202, failed=(201, 202)), "e")
    skipped = Evidence(kind=EvidenceKind.ERROR, engine="e", summary="s", data={"level": 512})
    assert level_digests([kat, skipped]) == {
        "1024": "failed total=202 failed=201,202 rejection=0",
        "512": "unchecked",
    }


def test_pack_is_registered() -> None:
    assert load_packs().packs["mlkem-wycheproof"] is KemWycheproofPack
