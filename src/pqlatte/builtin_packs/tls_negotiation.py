"""TLS 1.3 PQ negotiation: does a server pick ML-KEM when real clients offer it?

One forced probe (PQ as the only group) tells whether the server can do PQ at
all. Then each realistic client profile is replayed and the selected group is
classified: PQ selected is NEGOTIATED, classical selected is SUPPORTED if the
forced probe passed and ABSENT if the server refused it. A refusal counts only
if the server is known to work: it said it lacks TLS 1.3, or it completed another
handshake, or it answers TLS 1.2. Some servers refuse by hanging up without an alert;
see ``hangs_up_on_pq``.
"""

from collections.abc import Callable, Iterator, Sequence
from typing import ClassVar, Protocol

from pqlatte import targets, tls
from pqlatte.clients import CLIENTS
from pqlatte.engines.openssl import Handshake, OpenSSLEngine, SuiteEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.tls import REFUSALS
from pqlatte.tls_suites import Version

DEFAULT_PORT = 443
# Every PQ group OpenSSL 3.5 knows, hybrids first. Offering only X25519MLKEM768
# here once made a server with SecP256r1MLKEM768 alone look ABSENT.
FORCED = tls.offer(
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
)

# Synthetic client orders, for cases no default client covers. Each keeps
# P-256 and P-384 as classical fallbacks, as real stacks do, so a server
# without X25519 is still reached. pq-first key-shares the X25519 hybrid
# (browser-like), classical-first key-shares X25519 and accepts a PQ HRR,
# nist-pq-first prefers the NIST-curve hybrids (FIPS / CNSA 2.0 leaning).
GENERIC: dict[str, tls.Offer] = {
    "pq-first": tls.offer("X25519MLKEM768", "X25519", "secp256r1", "secp384r1"),
    "classical-first": tls.offer("X25519", "X25519MLKEM768", "secp256r1", "secp384r1"),
    "nist-pq-first": tls.offer(
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "X25519MLKEM768",
        "secp256r1",
        "secp384r1",
        "X25519",
    ),
}
PROFILES: dict[str, tls.Offer] = GENERIC | {n: c.offer for n, c in CLIENTS.items()}


def parse_target(target: str) -> tuple[str, int]:
    """``host``, ``host:port``, ``[v6]:port`` or a bare IPv6 address."""
    return targets.parse_target(target, DEFAULT_PORT)


def pq_capability(hs: Handshake) -> bool | None:
    if hs.ok:
        return True
    if hs.peer_alert in REFUSALS:
        return False
    return None


def hangs_up_on_pq(forced: Handshake, seen: Sequence[tls.Observation]) -> bool:
    """The silent end of the forced probe is about its groups, if it happens again.

    A client that sent an ML-KEM key share as well, and a classical group next to it, got
    a connection. So neither the size of such a hello nor the server's health is the cause.
    """
    return forced.closed and any(
        o.ok and not o.pq_selected and o.pq_names.intersection(o.key_shares) for o in seen
    )


class NegotiationEngine(TlsEngine, SuiteEngine, Protocol):
    """Handshakes by group, and a TLS 1.2 hello for servers that refuse all of those."""


def answers_tls12(engine: SuiteEngine, host: str, port: int, timeout_s: float) -> bool:
    """The server speaks TLS, if only an older version."""
    suites = engine.suites(Version.TLS1_2)
    seen = engine.select(host, port, Version.TLS1_2, suites, timeout_s)
    return seen.version is not None or seen.peer_alert == "protocol_version"


def capability_evidence(hs: Handshake, engine: str) -> Evidence:
    """Evidence of the forced probe, attached to the verdicts that rest on it."""
    if hs.ok:
        summary = f"forced probe (all PQ groups): selected {hs.group}"
    else:
        why = "closed twice without an alert" if hs.closed else hs.peer_alert or "no alert"
        summary = f"forced probe (all PQ groups): refused ({why})"
    return Evidence(
        kind=EvidenceKind.SELECTED_GROUP if hs.ok else EvidenceKind.ERROR,
        engine=engine,
        summary=summary,
        data={
            "offered": list(FORCED.groups),
            "group": hs.group,
            "ok": hs.ok,
            "alert": hs.peer_alert,
        },
    )


class TlsPqNegotiationPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-pq-negotiation",
        version="0.3.1",
        summary="TLS 1.3: is ML-KEM negotiated for real client key-share orders",
        surfaces=frozenset({Surface.TLS}),
        references=(
            "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-2673",
        ),
    )
    profiles: ClassVar[dict[str, tls.Offer]] = PROFILES
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT
    starttls: ClassVar[bool] = True

    def __init__(self, engine_factory: Callable[[], NegotiationEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)}")
        host, port = parse_target(ctx.target)
        engine = ctx.engine(self._engine_factory)

        ctx.before_connection()
        forced = engine.handshake(host, port, FORCED, ctx.timeout_s)
        seen: list[tls.Observation] = []
        for peer in ctx.peer_profiles:
            offer = self.profiles[peer]
            ctx.before_connection()
            hs = engine.handshake(host, port, offer, ctx.timeout_s)
            seen.append(
                tls.Observation(
                    peer_profile=peer,
                    offered=offer.groups,
                    key_shares=offer.key_shares,
                    ok=hs.ok,
                    group=hs.group,
                    hrr=hs.hrr,
                    alert=hs.peer_alert,
                    engine=engine.name,
                )
            )

        capable = pq_capability(forced)
        if hangs_up_on_pq(forced, seen):
            ctx.before_connection()
            if engine.handshake(host, port, FORCED, ctx.timeout_s).closed:
                capable = False
        works = forced.peer_alert == "protocol_version" or any(o.ok for o in seen)
        if capable is False and not works:
            # Everything was refused. Without a sign of life that proves nothing.
            ctx.before_connection()
            if not answers_tls12(engine, host, port, ctx.timeout_s):
                capable = None
        proof = None if capable is None else capability_evidence(forced, engine.name)
        for obs in seen:
            yield tls.classify(ctx.target, obs, capable, proof)
