"""ML-KEM / Kyber implicit rejection, checked through a library harness.

For each parameter set: key pair and ciphertext from fixed seeds, honest
round trip, then one bit flipped at every ciphertext position. Each answer
must equal the rejection key computed from ``z`` (pqlatte.fo). Any other
answer is a failed check, and failed checks become one vulnerability.

An error instead of a key is reported as a weakness of its own, with low
severity: it breaks FIPS 203 and tells the caller that the ciphertext was
changed, but it gives away no key and the pack shows no attack.

This is a library test. Over the network a client can be asked the same
question, and ephemeral keys are no obstacle because detecting the broken
check needs one handshake rather than a static key and many queries; but the
wire shows only whether the client reached the honest key, so a wrong
rejection value stays invisible there. See the pack tls-client-rejection.

Target: ``harness:<command>`` for a program speaking pqlatte-kem-harness/1.
Peer profiles pick the parameter sets; a set the harness refuses (``err``)
is recorded as not checked, not as a failure.
"""

from typing import ClassVar

from pqlatte import rejection
from pqlatte.builtin_packs._harness import PROFILES, KemHarnessPack
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.evidence import Evidence
from pqlatte.fo import Scheme
from pqlatte.packs import PackInfo, Surface
from pqlatte.rejection import RejectionScan
from pqlatte.vuln import Severity, Vulnerability

__all__ = ["PROFILES", "KemImplicitRejectionPack"]


class KemImplicitRejectionPack(KemHarnessPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="mlkem-implicit-rejection",
        version="0.2.0",
        summary="ML-KEM / Kyber: every mutated ciphertext must decapsulate to the rejection key",
        surfaces=frozenset({Surface.KEM}),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-10097",
            "https://rustsec.org/advisories/RUSTSEC-2026-0290.html",
        ),
    )

    def check(self, h: KemHarness, scheme: Scheme, level: int, engine: str) -> Evidence:
        return rejection.to_evidence(rejection.scan(h, scheme, level), engine)

    def vulnerability(self, target: str, scheme: Scheme, failed: list[Evidence]) -> Vulnerability:
        kind = "ML-KEM" if scheme is Scheme.MLKEM else "Kyber"
        names = ", ".join(e.summary.split(":", 1)[0] for e in failed)
        if all(RejectionScan.model_validate(e.data).only_refused for e in failed):
            return Vulnerability(
                id="mlkem-explicit-rejection",
                title=f"{kind} answers a changed ciphertext with an error ({names})",
                target=target,
                severity=Severity.LOW,
                evidence=tuple(failed),
                references=self.info.references[:1],
            )
        return Vulnerability(
            id="mlkem-implicit-rejection",
            title=f"{kind} implicit rejection bypass ({names})",
            target=target,
            severity=Severity.HIGH,
            evidence=tuple(failed),
            references=self.info.references,
        )
