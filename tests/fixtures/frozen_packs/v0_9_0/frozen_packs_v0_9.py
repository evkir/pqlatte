"""Three packs that together use every name of the pack API, the way other people would.

Frozen: see the README next to the folder. A new name of the API gets a new pack.
"""

from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from typing import ClassVar

from pqlatte.engines import NetworkEngine
from pqlatte.engines.openssl import Handshake, OpenSSLEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.targets import client_bind, harness_argv, parse_target
from pqlatte.tls import REFUSALS, Observation, Offer, classify, offer
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

PROBE = offer("X25519MLKEM768", "MLKEM1024")
CLIENTS = {
    "eager": Offer(("X25519MLKEM768", "X25519"), ("X25519MLKEM768", "X25519")),
    "late": Offer(groups=("X25519MLKEM768", "X25519"), key_shares=("X25519",)),
}


class ServerPack(AttackPack):
    """A network pack with the engine of PQLatte, and STARTTLS."""

    info: ClassVar[PackInfo] = PackInfo(
        name="frozen-server",
        version="1.0.0",
        summary="what two clients get",
        surfaces=frozenset({Surface.TLS}),
        references=("https://example.com/",),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(CLIENTS)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = 443
    opt_in: ClassVar[bool] = False
    starttls: ClassVar[bool] = True

    def __init__(self, factory: Callable[[], TlsEngine] = OpenSSLEngine) -> None:
        self._factory = factory

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        host, port = parse_target(ctx.target, 443)
        engine = ctx.engine(self._factory)
        ctx.before_connection()
        seen: Handshake = engine.handshake(host, port, PROBE, ctx.timeout_s)
        capable = True if seen.ok else False if seen.peer_alert in REFUSALS else None
        proof = Evidence(
            kind=EvidenceKind.SELECTED_GROUP if seen.ok else EvidenceKind.ERROR,
            engine=engine.name,
            summary="probe",
            data={"group": seen.group, "hrr": seen.hrr, "closed": seen.closed},
        )
        for name in ctx.peer_profiles:
            ctx.before_connection()
            got = engine.handshake(host, port, CLIENTS[name], ctx.timeout_s)
            obs = Observation(
                peer_profile=name,
                offered=CLIENTS[name].groups,
                key_shares=CLIENTS[name].key_shares,
                ok=got.ok,
                group=got.group,
                hrr=got.hrr,
                alert=got.peer_alert,
                engine=engine.name,
            )
            yield classify(ctx.target, obs, capable, proof)


class LibraryPack(AttackPack):
    """A pack for a program on this machine. Only checks, no findings."""

    info = PackInfo(
        name="frozen-library",
        version="1.0.0",
        summary="names the harness it was given",
        surfaces=frozenset({Surface.KEM}),
    )
    default_profiles = ("good", "bad", "unknown")
    opt_in = True

    def run(self, ctx: RunContext) -> Iterable[Result]:
        program = harness_argv(ctx.target)[0]
        outcomes = {"good": Outcome.PASSED, "bad": Outcome.FAILED, "unknown": Outcome.OBSERVED}
        results: list[Result] = []
        for profile in ctx.peer_profiles:
            check = Evidence(
                kind=EvidenceKind.KAT,
                engine=program,
                summary=profile,
                outcome=outcomes[profile],
                artifact_sha256="0" * 64,
                observed_at=datetime(2026, 12, 29, tzinfo=UTC),
            )
            results.append(check)
            if check.outcome is Outcome.FAILED:
                results.append(
                    Vulnerability(
                        id="frozen-bug",
                        title="a bug",
                        target=ctx.target,
                        severity=Severity.HIGH,
                        evidence=(check,),
                        cves=("CVE-2026-0001",),
                        references=("https://example.com/",),
                    )
                )
        return results


class Listener:
    """An engine of the pack's own."""

    name = "listener"

    def __init__(self) -> None:
        self.addresses: tuple[str, ...] = ()
        self.starttls: str | None = None


class ClientPack(AttackPack):
    """A pack that waits for clients. It gives every verdict a pack can build by hand."""

    info = PackInfo(
        name="frozen-client",
        version="1.0.0",
        summary="says where it would listen",
        surfaces=frozenset({Surface.TLS_CLIENT}),
    )
    default_profiles = tuple(v.value for v in Verdict)
    default_port = 4433

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        engine: NetworkEngine = ctx.engine(Listener)
        address, port = client_bind(ctx.target, 4433)
        where = f"{address} port {port}"
        wire = Evidence(kind=EvidenceKind.HANDSHAKE_TRANSCRIPT, engine=engine.name, summary=where)
        test = Evidence(
            kind=EvidenceKind.REJECTION,
            engine=engine.name,
            summary=where,
            outcome=Outcome.PASSED,
        )
        for profile in ctx.peer_profiles:
            verdict = Verdict(profile)
            yield Finding(
                target=ctx.target,
                peer_profile=profile,
                verdict=verdict,
                evidence=(wire, test) if verdict.is_conclusive else (),
                reason=None if verdict.at_least(Verdict.ABSENT) else "nobody came",
            )
