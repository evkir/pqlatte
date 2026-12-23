"""SLH-DSA through a signature harness (FIPS 205): NIST vectors and tampering.

Per parameter set: NIST ACVP verification and signing vectors, then one bit
flipped in each hash value of a valid signature (see pqlatte.slhdsa).

Failures become one vulnerability:

HIGH    an invalid or a tampered signature was accepted
MEDIUM  only a signature with bytes after its end was accepted, a valid one was
        refused, or a key or signature came out wrong

Target: ``sig-harness:<command>`` for a program speaking pqlatte-sig-harness/1.
"""

from typing import ClassVar

from pqlatte import slhdsa
from pqlatte.builtin_packs._sig_harness import SigHarnessPack
from pqlatte.engines.sig_harness import SigHarness
from pqlatte.evidence import Evidence
from pqlatte.packs import PackInfo, Surface
from pqlatte.vuln import Severity, Vulnerability


class SlhDsaChecksPack(SigHarnessPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="slhdsa-checks",
        version="0.1.0",
        summary="SLH-DSA: NIST vectors, and every hash value of a signature must be verified",
        surfaces=frozenset({Surface.SIGNATURE}),
        references=(
            "https://csrc.nist.gov/pubs/fips/205/final",
            "https://github.com/usnistgov/ACVP-Server",
        ),
    )
    scheme: ClassVar[str] = slhdsa.SCHEME
    default_profiles: ClassVar[tuple[str, ...]] = tuple(slhdsa.SETS)

    def check(self, h: SigHarness, name: str, engine: str) -> Evidence:
        return slhdsa.to_evidence(slhdsa.run(h, name), engine)

    def vulnerability(self, target: str, failed: list[Evidence]) -> Vulnerability:
        results = [slhdsa.SlhResult.model_validate(e.data) for e in failed]
        return Vulnerability(
            id="slhdsa-checks",
            title=f"SLH-DSA fails its checks ({', '.join(r.name for r in results)})",
            target=target,
            severity=Severity.HIGH if any(r.forgeable for r in results) else Severity.MEDIUM,
            evidence=tuple(failed),
            references=self.info.references,
        )
