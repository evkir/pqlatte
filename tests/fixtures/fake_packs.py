from collections.abc import Iterable

from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability


class GoodPack(AttackPack):
    info = PackInfo(name="good", version="0.1.0", summary="ok", surfaces=frozenset({Surface.TLS}))

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        for peer in ctx.peer_profiles:
            yield Finding(
                target=ctx.target,
                peer_profile=peer,
                verdict=Verdict.SUPPORTED,
                evidence=(Evidence(kind=EvidenceKind.ENGINE_LOG, engine="fake", summary="x"),),
            )


class NoInfoPack(AttackPack):
    def run(self, ctx: RunContext) -> Iterable[Finding]:
        return []


class NotAPack:
    pass


def broken() -> None:
    raise RuntimeError("boom")


class CrashPack(AttackPack):
    info = PackInfo(
        name="crash", version="0.1.0", summary="dies", surfaces=frozenset({Surface.TLS})
    )

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        raise RuntimeError("engine exploded")


class AbsentPack(AttackPack):
    info = PackInfo(name="absent", version="0.2.0", summary="no", surfaces=frozenset({Surface.TLS}))
    default_profiles = ("a", "b")

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        for peer in ctx.peer_profiles:
            yield Finding(
                target=ctx.target,
                peer_profile=peer,
                verdict=Verdict.ABSENT,
                evidence=(Evidence(kind=EvidenceKind.ERROR, engine="fake", summary="refused"),),
            )


class KemPack(AttackPack):
    """Implementation pack: one passed check, or a failed one plus a vulnerability."""

    info = PackInfo(name="kem", version="0.1.0", summary="impl", surfaces=frozenset({Surface.KEM}))
    default_profiles = ("ok", "broken")

    def run(self, ctx: RunContext) -> Iterable[Result]:
        for peer in ctx.peer_profiles:
            outcome = Outcome.FAILED if peer == "broken" else Outcome.PASSED
            ev = Evidence(
                kind=EvidenceKind.REJECTION, engine="fake", summary=f"{peer}", outcome=outcome
            )
            yield ev
            if outcome is Outcome.FAILED:
                yield Vulnerability(
                    id="mlkem-implicit-rejection",
                    title="bypass",
                    target=ctx.target,
                    severity=Severity.HIGH,
                    evidence=(ev,),
                )
