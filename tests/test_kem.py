import pytest

from pqlatte.evidence import EvidenceKind, Outcome
from pqlatte.kem import CIPHERTEXT_BYTES, find_vulnerability, parse_line, to_evidence
from pqlatte.vuln import Severity

VULN = "kem=1024 ct=1568 roundtrip=1 accepted=23 first=1537 last=1567"
CLEAN = "kem=768 ct=1088 roundtrip=1 accepted=0 first=- last=-"


def test_fips203_sizes() -> None:
    assert CIPHERTEXT_BYTES == {512: 768, 768: 1088, 1024: 1568}


def test_parse_vulnerable() -> None:
    r = parse_line(VULN)
    assert r.kem == 1024
    assert r.accepted == 23
    assert (r.first, r.last) == (1537, 1567)
    assert not r.passed


def test_parse_clean() -> None:
    r = parse_line(CLEAN)
    assert r.passed
    assert r.first is None


def test_roundtrip_failure_never_passes() -> None:
    assert not parse_line("kem=512 ct=768 roundtrip=0 accepted=0 first=- last=-").passed


@pytest.mark.parametrize(
    "line",
    [
        "kem=1024 ct=1088 roundtrip=1 accepted=0 first=- last=-",  # wrong size for level
        "kem=999 ct=768 roundtrip=1 accepted=0 first=- last=-",  # unknown level
        "kem=512 ct=768 roundtrip=1 accepted=2 first=- last=-",  # count without positions
        "kem=512 ct=768 roundtrip=1 accepted=0 first=3 last=3",  # positions without count
        "kem=512 ct=768 roundtrip=1 accepted=1 first=9 last=3",  # reversed
        "kem=512 ct=768 roundtrip=1 accepted=1 first=0 last=768",  # past the end
        "cpu avx2=1",
    ],
)
def test_parse_rejects_bad_lines(line: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - several distinct messages
        parse_line(line)


def test_evidence_records_outcome() -> None:
    e = to_evidence(parse_line(VULN), "wolfssl-5.9.1")
    assert e.kind is EvidenceKind.REJECTION
    assert e.outcome is Outcome.FAILED
    assert "implicit rejection broken" in e.summary
    assert to_evidence(parse_line(CLEAN), "x").outcome is Outcome.PASSED


def test_find_vulnerability() -> None:
    results = [parse_line(CLEAN), parse_line(VULN)]
    v = find_vulnerability("kem-wolfssl-5.9.1-avx2", results, "wolfssl-5.9.1")
    assert v is not None
    assert v.id == "mlkem-implicit-rejection"
    assert v.severity is Severity.HIGH
    assert "ML-KEM-1024" in v.title
    assert len(v.evidence) == 1
    assert v.evidence[0].outcome is Outcome.FAILED


def test_no_vulnerability_when_all_pass() -> None:
    assert find_vulnerability("t", [parse_line(CLEAN)], "x") is None
