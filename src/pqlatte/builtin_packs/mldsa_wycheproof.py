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
What the harness does not support is reported as not checked, not as failed.
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import mldsa, targets
from pqlatte.engines.sig_harness import HarnessUnsupported, SigHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.vuln import Severity, Vulnerability

PROFILES: dict[str, int] = {str(level): level for level in mldsa.LEVELS}
SigHarnessFactory = Callable[[list[str], float], SigHarness]


class MlDsaWycheproofPack(AttackPack):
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
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)

    def __init__(self, harness_factory: SigHarnessFactory = SigHarness) -> None:
        self._harness_factory = harness_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - PROFILES.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use 44, 65, 87)")
        failed: list[Evidence] = []
        with self._harness_factory(targets.harness_argv(ctx.target), ctx.timeout_s) as h:
            engine = f"harness:{h.hello()}"
            for peer in ctx.peer_profiles:
                ev = _check(h, PROFILES[peer], engine)
                yield ev
                if ev.outcome is Outcome.FAILED:
                    failed.append(ev)
        if failed:
            yield self._vulnerability(ctx.target, failed)

    def _vulnerability(self, target: str, failed: list[Evidence]) -> Vulnerability:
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


def _check(h: SigHarness, level: int, engine: str) -> Evidence:
    try:
        return mldsa.to_evidence(mldsa.run(h, level), engine)
    except HarnessUnsupported as exc:
        return Evidence(
            kind=EvidenceKind.ERROR,
            engine=engine,
            summary=f"ML-DSA-{level}: not checked, {exc}",
            data={"scheme": mldsa.SCHEME, "level": level},
        )
