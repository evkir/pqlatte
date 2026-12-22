"""ML-KEM / Kyber implicit rejection, checked through a library harness.

For each parameter set: key pair and ciphertext from fixed seeds, honest
round trip, then one bit flipped at every ciphertext position. Each answer
must equal the rejection key computed from ``z`` (pqlatte.fo). Any other
answer is a failed check, and failed checks become one vulnerability.

This is a library test: TLS and SSH clients decapsulate with ephemeral keys,
so the same property cannot be observed over the network.

Target: ``harness:<command>`` for a program speaking pqlatte-kem-harness/1.
Peer profiles pick the parameter sets; a set the harness refuses (``err``)
is recorded as not checked, not as a failure.
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import fo, rejection, targets
from pqlatte.engines.kem_harness import HarnessRefused, KemHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.vuln import Severity, Vulnerability

PROFILES: dict[str, int] = {"512": 512, "768": 768, "1024": 1024}


class KemImplicitRejectionPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="mlkem-implicit-rejection",
        version="0.1.0",
        summary="ML-KEM / Kyber: every mutated ciphertext must decapsulate to the rejection key",
        surfaces=frozenset({Surface.KEM}),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-10097",
            "https://rustsec.org/advisories/RUSTSEC-2026-0290.html",
        ),
    )
    profiles: ClassVar[dict[str, int]] = PROFILES
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)

    def __init__(
        self, harness_factory: Callable[[list[str], float], KemHarness] = KemHarness
    ) -> None:
        self._harness_factory = harness_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use 512, 768, 1024)")
        argv = targets.harness_argv(ctx.target)
        failed: list[Evidence] = []
        names: list[str] = []
        with self._harness_factory(argv, ctx.timeout_s) as h:
            hello = h.hello()
            engine = f"harness:{hello.impl}"
            for peer in ctx.peer_profiles:
                level = self.profiles[peer]
                try:
                    result = rejection.scan(h, hello.scheme, level)
                except HarnessRefused as exc:
                    yield Evidence(
                        kind=EvidenceKind.ERROR,
                        engine=engine,
                        summary=(
                            f"{fo.display_name(hello.scheme, level)}: not checked,"
                            f" harness refused: {exc}"
                        ),
                        outcome=Outcome.OBSERVED,
                        data={"scheme": hello.scheme.value, "level": level},
                    )
                    continue
                ev = rejection.to_evidence(result, engine)
                yield ev
                if not result.passed:
                    failed.append(ev)
                    names.append(result.name)
        if failed:
            kind = "ML-KEM" if hello.scheme is Scheme.MLKEM else "Kyber"
            yield Vulnerability(
                id="mlkem-implicit-rejection",
                title=f"{kind} implicit rejection bypass ({', '.join(names)})",
                target=ctx.target,
                severity=Severity.HIGH,
                evidence=tuple(failed),
                references=self.info.references,
            )
