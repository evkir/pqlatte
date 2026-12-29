"""Example pack: does a server negotiate post-quantum TLS with your own clients?

The built-in tls-pq-negotiation pack replays browsers, Go, OpenSSL and Java. An
organisation also has clients nobody else has: payment terminals, agents, old
gateways. Put their offers in CLIENTS and this pack gives a verdict for each.

It shows what every network pack does: describe itself in ``info``, say what it
sends (``activity``), wait for the rate limit before each connection, let an
engine do the protocol work, and yield findings that carry their evidence.
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import targets, tls
from pqlatte.engines.openssl import OpenSSLEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity

# Groups in the client's order, then the ones it sends a key share for.
# These two are made up. Take yours from a capture of the client's ClientHello.
CLIENTS: dict[str, tls.Offer] = {
    # Sends a P-256 key share; its hybrid would take a second round trip.
    "terminal": tls.Offer(("SecP256r1MLKEM768", "secp256r1"), ("secp256r1",)),
    # Sends the hybrid key share at once.
    "agent": tls.Offer(("X25519MLKEM768", "X25519"), ("X25519MLKEM768",)),
}
# Post-quantum groups only: tells SUPPORTED (server can, client did not get it)
# from ABSENT (server cannot).
PQ_ONLY = tls.offer("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
# The alerts that mean "no common group". Anything else proves nothing.
REFUSALS = frozenset({"handshake_failure", "insufficient_security"})


class OwnClientsPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="example-own-clients",
        version="0.1.0",
        summary="TLS 1.3: is ML-KEM negotiated for our own clients",
        surfaces=frozenset({Surface.TLS}),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(CLIENTS)
    # Ordinary handshakes only. Without this line the pack would count as active.
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = 443

    def __init__(self, engine_factory: Callable[[], TlsEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory  # tests pass a fake here

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        unknown = sorted(set(ctx.peer_profiles) - CLIENTS.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)}")
        host, port = targets.parse_target(ctx.target, 443)
        engine = ctx.engine(self._engine_factory)

        ctx.before_connection()
        probe = engine.handshake(host, port, PQ_ONLY, ctx.timeout_s)
        capable = True if probe.ok else False if probe.peer_alert in REFUSALS else None
        proof = Evidence(
            kind=EvidenceKind.SELECTED_GROUP if probe.ok else EvidenceKind.ERROR,
            engine=engine.name,
            summary=f"only PQ groups offered: {probe.group or probe.peer_alert or 'no answer'}",
            data={"offered": list(PQ_ONLY.groups), "group": probe.group, "ok": probe.ok},
        )

        for client in ctx.peer_profiles:
            offer = CLIENTS[client]
            ctx.before_connection()
            seen = engine.handshake(host, port, offer, ctx.timeout_s)
            observation = tls.Observation(
                peer_profile=client,
                offered=offer.groups,
                key_shares=offer.key_shares,
                ok=seen.ok,
                group=seen.group,
                hrr=seen.hrr,
                engine=engine.name,
            )
            # Gives NEGOTIATED, SUPPORTED, ABSENT or INCONCLUSIVE, with the evidence for it.
            yield tls.classify(ctx.target, observation, capable, proof)
