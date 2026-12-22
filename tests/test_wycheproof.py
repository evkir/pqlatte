import sys
from pathlib import Path

import pytest

from pqlatte import fo, wycheproof
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.evidence import Outcome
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
