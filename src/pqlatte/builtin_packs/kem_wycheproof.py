"""Wycheproof ML-KEM vectors through a library harness (FIPS 203 only).

Per parameter set: every vector of the vendored Wycheproof file (key
generation from seed, decapsulation of valid, random, bit-flipped and
malleable ciphertexts, and refusal of malformed inputs). Failures become
one vulnerability: HIGH if an implicit-rejection vector failed, MEDIUM
otherwise (a wrong key or a malformed input accepted).

Kyber round 3 harnesses are recorded as not checked: the vectors are for
the FIPS 203 key derivation.
"""

from typing import ClassVar

from pqlatte import wycheproof
from pqlatte.builtin_packs._harness import KemHarnessPack
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.evidence import Evidence
from pqlatte.fo import Scheme
from pqlatte.packs import PackInfo, Surface
from pqlatte.vuln import Severity, Vulnerability


class KemWycheproofPack(KemHarnessPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="mlkem-wycheproof",
        version="0.1.1",
        summary="ML-KEM: Wycheproof key generation and decapsulation vectors",
        surfaces=frozenset({Surface.KEM}),
        references=(
            "https://github.com/C2SP/wycheproof",
            "https://csrc.nist.gov/pubs/fips/203/final",
        ),
    )

    def check(self, h: KemHarness, scheme: Scheme, level: int, engine: str) -> Evidence | None:
        if scheme is not Scheme.MLKEM:
            return None
        return wycheproof.to_evidence(wycheproof.run(h, level), engine)

    def vulnerability(self, target: str, scheme: Scheme, failed: list[Evidence]) -> Vulnerability:
        rejection = any(e.data.get("rejection_failed") for e in failed)
        names = ", ".join(e.summary.split(":", 1)[0] for e in failed)
        return Vulnerability(
            id="mlkem-wycheproof",
            title=f"ML-KEM fails Wycheproof vectors ({names})",
            target=target,
            severity=Severity.HIGH if rejection else Severity.MEDIUM,
            evidence=tuple(failed),
            references=self.info.references,
        )
