from collections.abc import Iterable
from typing import Any, ClassVar

from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability


class GoodPack(AttackPack):
    info = PackInfo(name="good", version="0.1.0", summary="ok", surfaces=frozenset({Surface.TLS}))
    activity = Activity.DISCOVERY
    default_port: ClassVar[int | None] = 443

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        for peer in ctx.peer_profiles:
            ctx.before_connection()
            yield Finding(
                target=ctx.target,
                peer_profile=peer,
                verdict=Verdict.SUPPORTED,
                evidence=(Evidence(kind=EvidenceKind.ENGINE_LOG, engine="fake", summary="x"),),
            )


class NoInfoPack(AttackPack):
    def run(self, ctx: RunContext) -> Iterable[Finding]:
        return []


class NoRunPack(AttackPack):
    info = PackInfo(name="no-run", version="1", summary="x", surfaces=frozenset({Surface.TLS}))


class NeedyPack(GoodPack):
    info = PackInfo(name="needy", version="1", summary="x", surfaces=frozenset({Surface.TLS}))

    def __init__(self, engine: str) -> None:
        self.engine = engine


class NotAPack:
    pass


def broken() -> None:
    raise RuntimeError("boom")


class CrashPack(AttackPack):
    info = PackInfo(
        name="crash", version="0.1.0", summary="dies", surfaces=frozenset({Surface.TLS})
    )
    activity = Activity.DISCOVERY
    default_port = 443

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        raise RuntimeError("engine exploded")


class AbsentPack(AttackPack):
    info = PackInfo(name="absent", version="0.2.0", summary="no", surfaces=frozenset({Surface.TLS}))
    default_profiles = ("a", "b")
    activity = Activity.DISCOVERY
    default_port = 443

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        for peer in ctx.peer_profiles:
            yield Finding(
                target=ctx.target,
                peer_profile=peer,
                verdict=Verdict.ABSENT,
                evidence=(Evidence(kind=EvidenceKind.ERROR, engine="fake", summary="refused"),),
            )


class ClientPack(AttackPack):
    """Listening pack: its target is an endpoint, its peer whoever connects."""

    info = PackInfo(
        name="client",
        version="0.1.0",
        summary="listens",
        surfaces=frozenset({Surface.TLS_CLIENT}),
    )
    default_port: ClassVar[int | None] = 4433

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        return []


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


class LoudPack(GoodPack):
    """Says nothing about its activity, like a careless third-party pack."""

    info = PackInfo(name="loud", version="0.1.0", summary="x", surfaces=frozenset({Surface.TLS}))
    activity = AttackPack.activity
    default_port = AttackPack.default_port


class MutePack(AttackPack):
    """Reaches no conclusion for the peers named ``unclear``."""

    info = PackInfo(name="mute", version="0.1.0", summary="?", surfaces=frozenset({Surface.TLS}))
    default_profiles = ("unclear",)
    activity = Activity.DISCOVERY
    default_port = 443

    def run(self, ctx: RunContext) -> Iterable[Finding]:
        for peer in ctx.peer_profiles:
            unclear = peer == "unclear"
            yield Finding(
                target=ctx.target,
                peer_profile=peer,
                verdict=Verdict.INCONCLUSIVE if unclear else Verdict.SUPPORTED,
                evidence=(Evidence(kind=EvidenceKind.ERROR, engine="fake", summary="timeout"),),
                reason="timeout" if unclear else None,
            )


class StrayPack(AttackPack):
    """Yields something that is no result after a good check. Not type-checked, as many packs."""

    info = PackInfo(name="stray", version="0.1.0", summary="x", surfaces=frozenset({Surface.TLS}))

    def run(self, ctx: RunContext) -> Iterable[Any]:
        yield Evidence(kind=EvidenceKind.KAT, engine="fake", summary="ok", outcome=Outcome.PASSED)
        yield {"dict": {"outcome": "failed"}, "str": "failed"}.get(ctx.peer_profiles[0])
