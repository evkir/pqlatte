"""ML-KEM implicit-rejection results (FIPS 203, Algorithm 18).

Decapsulating a modified ciphertext must not return the original shared
secret. The lab probe flips one bit in every ciphertext byte and counts
how many mutations were still accepted; any non-zero count is a broken
implementation (e.g. wolfSSL CVE-2026-10097: the AVX2 compare skipped the
last 32 bytes of ML-KEM-1024 ciphertexts).
"""

import re

from pydantic import BaseModel, ConfigDict, Field

from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.vuln import Severity, Vulnerability

# Ciphertext sizes from FIPS 203, Table 3.
CIPHERTEXT_BYTES = {512: 768, 768: 1088, 1024: 1568}

_LINE = re.compile(
    r"^kem=(?P<kem>\d+) ct=(?P<ct>\d+) roundtrip=(?P<rt>[01]) accepted=(?P<acc>\d+)"
    r" first=(?P<first>\d+|-) last=(?P<last>\d+|-)$"
)


class RejectionResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kem: int
    ciphertext_bytes: int = Field(gt=0)
    roundtrip: bool
    accepted: int = Field(ge=0)
    first: int | None = None
    last: int | None = None

    @property
    def passed(self) -> bool:
        return self.roundtrip and self.accepted == 0


def parse_line(line: str) -> RejectionResult:
    m = _LINE.fullmatch(line.strip())
    if m is None:
        raise ValueError(f"unparseable rejection line: {line!r}")
    kem, ct = int(m["kem"]), int(m["ct"])
    if CIPHERTEXT_BYTES.get(kem) != ct:
        raise ValueError(
            f"ML-KEM-{kem} ciphertext must be {CIPHERTEXT_BYTES.get(kem)} bytes, got {ct}"
        )
    first = None if m["first"] == "-" else int(m["first"])
    last = None if m["last"] == "-" else int(m["last"])
    acc = int(m["acc"])
    if (acc == 0) != (first is None) or (first is None) != (last is None):
        raise ValueError(f"inconsistent accepted/first/last: {line!r}")
    if first is not None and last is not None and not 0 <= first <= last < ct:
        raise ValueError(f"accepted positions out of range: {line!r}")
    return RejectionResult(
        kem=kem, ciphertext_bytes=ct, roundtrip=m["rt"] == "1", accepted=acc, first=first, last=last
    )


def to_evidence(result: RejectionResult, engine: str) -> Evidence:
    if result.passed:
        summary = (
            f"ML-KEM-{result.kem}: all {result.ciphertext_bytes} single-byte mutations rejected"
        )
    else:
        summary = (
            f"ML-KEM-{result.kem}: {result.accepted} mutated ciphertexts accepted"
            f" (bytes {result.first}..{result.last}); implicit rejection broken"
        )
    return Evidence(
        kind=EvidenceKind.REJECTION,
        engine=engine,
        summary=summary,
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )


def find_vulnerability(
    target: str, results: list[RejectionResult], engine: str
) -> Vulnerability | None:
    """Turn failed rejection results into one vulnerability, or None if all passed.

    The probe cannot tell which CVE it reproduced, so no CVE id is attached
    here; callers that know the affected product and version add it.
    """
    failed = [to_evidence(r, engine) for r in results if not r.passed]
    if not failed:
        return None
    levels = ", ".join(f"ML-KEM-{r.kem}" for r in results if not r.passed)
    return Vulnerability(
        id="mlkem-implicit-rejection",
        title=f"ML-KEM implicit rejection bypass ({levels})",
        target=target,
        severity=Severity.HIGH,
        evidence=tuple(failed),
        references=("https://csrc.nist.gov/pubs/fips/203/final",),
    )
