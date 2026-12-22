import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from pqlatte import fo, rejection
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.rejection import RejectionScan

REF = Path(__file__).parent / "fixtures" / "kem_harness_ref.py"
# A sample across the whole ciphertext plus the full ML-KEM-768 tail (bytes 1056..1087).
POSITIONS = [*range(0, 1056, 97), *range(1056, 1088)]


@pytest.fixture
def harness(request: pytest.FixtureRequest) -> Iterator[KemHarness]:
    with KemHarness([sys.executable, str(REF), request.param]) as h:
        yield h


@pytest.mark.parametrize("harness", ["correct"], indirect=True)
def test_correct_implementation_passes(harness: KemHarness) -> None:
    result = rejection.scan(harness, Scheme.MLKEM, 768, POSITIONS)
    assert result.passed
    assert result.checked == len(POSITIONS)
    assert rejection.to_evidence(result, "ref").outcome is Outcome.PASSED


@pytest.mark.parametrize("harness", ["skip-rejection"], indirect=True)
def test_skipped_rejection_is_caught_even_when_the_key_changes(harness: KemHarness) -> None:
    # The RUSTSEC-2026-0290 class: comparing with the original secret alone
    # would miss every position where the decrypted message changed.
    result = rejection.scan(harness, Scheme.MLKEM, 768, POSITIONS)
    assert not result.passed
    assert set(result.accepted) | set(result.wrong) == set(POSITIONS)
    assert result.wrong, "some mutations change the message and give a new key"


@pytest.mark.parametrize("harness", ["tail-compare"], indirect=True)
def test_tail_compare_is_caught_only_in_the_tail(harness: KemHarness) -> None:
    result = rejection.scan(harness, Scheme.MLKEM, 768, POSITIONS)
    bad = set(result.accepted) | set(result.wrong)
    assert bad
    assert bad <= set(range(1056, 1088))
    ev = rejection.to_evidence(result, "ref")
    assert ev.outcome is Outcome.FAILED
    assert "implicit rejection broken" in ev.summary


@pytest.mark.parametrize("harness", ["correct"], indirect=True)
def test_wrong_scheme_is_reported_as_wrong_keys(harness: KemHarness) -> None:
    # An ML-KEM implementation checked against the Kyber r3 formula fails:
    # the oracle is strict about which rejection key is correct.
    result = rejection.scan(harness, Scheme.KYBER_R3, 768, [0, 1087])
    assert result.wrong == (0, 1087)


class ShortKeys:
    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        return bytes(fo.ek_bytes(level)), bytes(10)

    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        return bytes(fo.CIPHERTEXT_BYTES[level]), bytes(32)

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        return bytes(32)


def test_wrong_sizes_from_the_harness_are_refused() -> None:
    with pytest.raises(ValueError, match="dk=10 bytes"):
        rejection.scan(ShortKeys(), Scheme.MLKEM, 512)


def test_digest() -> None:
    assert rejection.digest(scan()) == "passed roundtrip=1 checked=1568 accepted=0 wrong=0"
    assert (
        rejection.digest(scan(accepted=(1537, 1550, 1567)))
        == "failed roundtrip=1 checked=1568 accepted=3[1537..1567] wrong=0"
    )


def test_level_digests() -> None:
    passed = rejection.to_evidence(scan(), "e")
    refused = Evidence(
        kind=EvidenceKind.ERROR, engine="e", summary="no", data={"scheme": "ml-kem", "level": 512}
    )
    assert rejection.level_digests([refused, passed]) == {
        "512": "unchecked",
        "1024": "passed roundtrip=1 checked=1568 accepted=0 wrong=0",
    }


def scan(**kw: object) -> RejectionScan:
    base: dict[str, object] = {
        "scheme": Scheme.MLKEM,
        "level": 1024,
        "ciphertext_bytes": 1568,
        "roundtrip": True,
        "checked": 1568,
    }
    return RejectionScan.model_validate(base | kw)


@pytest.mark.parametrize(
    ("result", "passed", "text"),
    [
        (scan(), True, "ML-KEM-1024: 1568 mutated ciphertexts, all implicitly rejected"),
        (scan(roundtrip=False), False, "honest ciphertext did not round-trip"),
        (scan(checked=0), False, "no positions checked"),
        (
            scan(accepted=(1537, 1567)),
            False,
            "original key returned for 2 (bytes 1537..1567); implicit rejection broken",
        ),
        (
            scan(wrong=(3,), scheme=Scheme.KYBER_R3),
            False,
            "Kyber-1024: key other than the rejection key for 1 (bytes 3..3)",
        ),
    ],
)
def test_evidence_summary(result: RejectionScan, passed: bool, text: str) -> None:
    ev = rejection.to_evidence(result, "e")
    assert result.passed is passed
    assert text in ev.summary
    assert ev.data["level"] == 1024
