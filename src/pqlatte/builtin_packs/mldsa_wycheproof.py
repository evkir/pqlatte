"""Wycheproof ML-DSA vectors through a signature harness (FIPS 204).

Per parameter set: every verification vector (valid signatures, malformed
hints, coefficients out of range, wrong lengths, rare edge cases) and every
signing vector with a message (key generation from a seed, then the exact
signature).

Failures become one vulnerability:

HIGH    an invalid signature was accepted
MEDIUM  only a second encoding of a genuine signature was accepted, a valid
        signature was refused, or a key or signature came out wrong

Target: ``sig-harness:<command>`` for a program speaking pqlatte-sig-harness/1.
"""

from typing import ClassVar

from pqlatte import mldsa
from pqlatte.builtin_packs._sig_harness import SigHarnessPack
from pqlatte.engines.sig_harness import SigHarness
from pqlatte.evidence import Evidence
from pqlatte.packs import PackInfo, Surface
from pqlatte.vuln import Severity, Vulnerability


class MlDsaWycheproofPack(SigHarnessPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="mldsa-wycheproof",
        version="0.1.0",
        summary="ML-DSA: Wycheproof verification, key generation and signing vectors",
        surfaces=frozenset({Surface.SIGNATURE}),
        references=(
            "https://github.com/C2SP/wycheproof",
            "https://csrc.nist.gov/pubs/fips/204/final",
        ),
    )
    scheme: ClassVar[str] = mldsa.SCHEME
    default_profiles: ClassVar[tuple[str, ...]] = tuple(map(str, mldsa.LEVELS))

    def check(self, h: SigHarness, name: str, engine: str) -> Evidence:
        return mldsa.to_evidence(mldsa.run(h, int(name)), engine)

    def vulnerability(self, target: str, failed: list[Evidence]) -> Vulnerability:
        results = [mldsa.SigResult.model_validate(e.data) for e in failed]
        forged = any(r.accepted and not r.only_malleable for r in results)
        return Vulnerability(
            id="mldsa-wycheproof",
            title=f"ML-DSA fails Wycheproof vectors ({', '.join(r.name for r in results)})",
            target=target,
            severity=Severity.HIGH if forged else Severity.MEDIUM,
            evidence=tuple(failed),
            references=self.info.references,
        )
