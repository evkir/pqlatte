"""Shared run loop for packs that test a signature library through a harness.

A subclass checks one parameter set at a time and turns the failed checks of a
run into one vulnerability. Whatever the harness does not support is reported
as not checked, not as failed.
"""

from abc import abstractmethod
from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import targets
from pqlatte.engines.sig_harness import HarnessUnsupported, SigHarness
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, Result, RunContext
from pqlatte.vuln import Vulnerability

SigHarnessFactory = Callable[[list[str], float], SigHarness]


class SigHarnessPack(AttackPack):
    scheme: ClassVar[str]  # as harnesses announce it

    def __init__(self, harness_factory: SigHarnessFactory = SigHarness) -> None:
        self._harness_factory = harness_factory

    @abstractmethod
    def check(self, h: SigHarness, name: str, engine: str) -> Evidence:
        """Evidence for one parameter set. May raise HarnessUnsupported."""

    @abstractmethod
    def vulnerability(self, target: str, failed: list[Evidence]) -> Vulnerability:
        """One vulnerability for all failed parameter sets of a run."""

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - set(self.default_profiles))
        if unknown:
            known = ", ".join(self.default_profiles)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {known})")
        failed: list[Evidence] = []
        with self._harness_factory(targets.harness_argv(ctx.target), ctx.timeout_s) as h:
            hello = h.hello()
            engine = f"harness:{hello.impl}"
            for name in ctx.peer_profiles:
                try:
                    if self.scheme not in hello.schemes:
                        raise HarnessUnsupported(f"the harness has no {self.scheme}")
                    ev = self.check(h, name, engine)
                except HarnessUnsupported as exc:
                    ev = self._not_checked(engine, name, str(exc))
                yield ev
                if ev.outcome is Outcome.FAILED:
                    failed.append(ev)
        if failed:
            yield self.vulnerability(ctx.target, failed)

    def _not_checked(self, engine: str, name: str, why: str) -> Evidence:
        return Evidence(
            kind=EvidenceKind.ERROR,
            engine=engine,
            summary=f"{self.scheme.upper()}-{name}: not checked, {why}",
            data={"scheme": self.scheme, "level": name},
        )
