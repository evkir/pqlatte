import pytest
from pydantic import ValidationError

from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.vuln import Severity, Vulnerability

FAILED = Evidence(kind=EvidenceKind.REJECTION, engine="t", summary="x", outcome=Outcome.FAILED)
PASSED = Evidence(kind=EvidenceKind.REJECTION, engine="t", summary="x", outcome=Outcome.PASSED)


def vuln(**kw: object) -> Vulnerability:
    base: dict[str, object] = {
        "id": "mlkem-implicit-rejection",
        "title": "t",
        "target": "x",
        "severity": Severity.HIGH,
        "evidence": (FAILED,),
    }
    return Vulnerability.model_validate(base | kw)


def test_valid() -> None:
    v = vuln(cves=("CVE-2026-10097",))
    assert v.cves == ("CVE-2026-10097",)


def test_needs_failed_evidence() -> None:
    with pytest.raises(ValidationError, match="failed check"):
        vuln(evidence=(PASSED,))
    with pytest.raises(ValidationError):
        vuln(evidence=())


@pytest.mark.parametrize("cve", ["CVE-26-1", "cve-2026-10097", "GHSA-xxxx"])
def test_rejects_bad_cve_ids(cve: str) -> None:
    with pytest.raises(ValidationError, match="not CVE ids"):
        vuln(cves=(cve,))


@pytest.mark.parametrize("bad", ["A", "has space", "-x"])
def test_id_is_slug(bad: str) -> None:
    with pytest.raises(ValidationError, match="slug"):
        vuln(id=bad)


def test_roundtrip_json() -> None:
    v = vuln()
    assert Vulnerability.model_validate_json(v.model_dump_json()) == v
