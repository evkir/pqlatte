"""TLS 1.3 PQ negotiation: does a server pick ML-KEM when real clients offer it?

One forced probe (PQ as the only group) tells whether the server can do PQ at
all. Then each realistic client profile is replayed and the selected group is
classified: PQ selected is NEGOTIATED, classical selected is SUPPORTED if the
forced probe passed and ABSENT if the server refused it.
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import targets, tls
from pqlatte.clients import CLIENTS
from pqlatte.engines.openssl import Handshake, OpenSSLEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity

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
# Fatal alerts that mean "no common group" rather than a broken peer.
REFUSALS = frozenset({"handshake_failure", "insufficient_security"})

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


def capability_evidence(hs: Handshake, engine: str) -> Evidence:
    """Evidence of the forced probe, attached to the verdicts that rest on it."""
    if hs.ok:
        summary = f"forced probe (all PQ groups): selected {hs.group}"
    else:
        summary = f"forced probe (all PQ groups): refused ({hs.peer_alert or 'no alert'})"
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
        version="0.3.0",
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

    def __init__(self, engine_factory: Callable[[], TlsEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)}")
        host, port = parse_target(ctx.target)
        engine = ctx.engine(self._engine_factory)

        ctx.before_connection()
        forced = engine.handshake(host, port, FORCED, ctx.timeout_s)
        capable = pq_capability(forced)
        proof = None if capable is None else capability_evidence(forced, engine.name)
        for peer in ctx.peer_profiles:
            offer = self.profiles[peer]
            ctx.before_connection()
            hs = engine.handshake(host, port, offer, ctx.timeout_s)
            obs = tls.Observation(
                peer_profile=peer,
                offered=offer.groups,
                key_shares=offer.key_shares,
                ok=hs.ok,
                group=hs.group,
                hrr=hs.hrr,
                engine=engine.name,
            )
            yield tls.classify(ctx.target, obs, capable, proof)
