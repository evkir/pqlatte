"""Shared run loop for packs that test a KEM library through a harness.

A subclass checks one parameter set at a time and says which checks failed;
this base starts the harness, validates profiles, records levels the
harness refuses as not checked (never as failed) and turns all failures of
one run into a single vulnerability.
"""

from abc import abstractmethod
from collections.abc import Callable, Iterable, Iterator
from typing import ClassVar

from pqlatte import fo, mldsa, rejection, slhdsa, targets, wycheproof
from pqlatte.engines.kem_harness import HarnessRefused, KemHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.packs import AttackPack, Result, RunContext
from pqlatte.vuln import Vulnerability

PROFILES: dict[str, int] = {"512": 512, "768": 768, "1024": 1024}

HarnessFactory = Callable[[list[str], float], KemHarness]


class KemHarnessPack(AttackPack):
    profiles: ClassVar[dict[str, int]] = PROFILES
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)

    def __init__(self, harness_factory: HarnessFactory = KemHarness) -> None:
        self._harness_factory = harness_factory

    @abstractmethod
    def check(self, h: KemHarness, scheme: Scheme, level: int, engine: str) -> Evidence | None:
        """Evidence for one level, or None if this pack does not apply to the scheme."""

    @abstractmethod
    def vulnerability(self, target: str, scheme: Scheme, failed: list[Evidence]) -> Vulnerability:
        """One vulnerability for all failed levels of a run."""

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use 512, 768, 1024)")
        argv = targets.harness_argv(ctx.target)
        failed: list[Evidence] = []
        with self._harness_factory(argv, ctx.timeout_s) as h:
            hello = h.hello()
            engine = f"harness:{hello.impl}"
            for peer in ctx.peer_profiles:
                level = self.profiles[peer]
                try:
                    ev = self.check(h, hello.scheme, level, engine)
                except HarnessRefused as exc:
                    ev = not_checked(engine, hello.scheme, level, f"harness refused: {exc}")
                if ev is None:
                    ev = not_checked(engine, hello.scheme, level, f"{self.info.name} needs ML-KEM")
                yield ev
                if ev.outcome is Outcome.FAILED:
                    failed.append(ev)
        if failed:
            yield self.vulnerability(ctx.target, hello.scheme, failed)


def level_digests(checks: Iterable[Evidence]) -> dict[str, str]:
    """Level -> one stable line per check, for ground truth; ``unchecked`` if skipped."""
    out: dict[str, str] = {}
    for ev in checks:
        level = str(ev.data.get("level"))
        if ev.kind is EvidenceKind.REJECTION:
            out[level] = rejection.digest(rejection.RejectionScan.model_validate(ev.data))
        elif ev.kind is EvidenceKind.KAT and ev.data.get("scheme") == mldsa.SCHEME:
            out[level] = mldsa.digest(mldsa.SigResult.model_validate(ev.data))
        elif ev.kind is EvidenceKind.KAT and ev.data.get("scheme") == slhdsa.SCHEME:
            out[level] = slhdsa.digest(slhdsa.SlhResult.model_validate(ev.data))
        elif ev.kind is EvidenceKind.KAT:
            out[level] = wycheproof.digest(wycheproof.KatResult.model_validate(ev.data))
        else:
            out[level] = "unchecked"
    return out


def not_checked(engine: str, scheme: Scheme, level: int, why: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.ERROR,
        engine=engine,
        summary=f"{fo.display_name(scheme, level)}: not checked, {why}",
        outcome=Outcome.OBSERVED,
        data={"scheme": scheme.value, "level": level},
    )
