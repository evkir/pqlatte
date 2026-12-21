from collections.abc import Iterable

from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.verdict import Verdict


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
