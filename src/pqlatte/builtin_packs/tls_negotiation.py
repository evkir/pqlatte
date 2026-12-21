"""TLS 1.3 PQ negotiation: does a server pick ML-KEM when real clients offer it?

One forced probe (PQ as the only group) tells whether the server can do PQ at
all. Then each realistic client profile is replayed and the selected group is
classified: PQ selected is NEGOTIATED, classical selected is SUPPORTED if the
forced probe passed and ABSENT if the server refused it.
"""

import ipaddress
from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import tls
from pqlatte.engines.openssl import Handshake, OpenSSLEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface

DEFAULT_PORT = 443
FORCED: tuple[str, ...] = ("X25519MLKEM768",)
# Fatal alerts that mean "no common group" rather than a broken peer.
REFUSALS = frozenset({"handshake_failure", "insufficient_security"})

# Key share order of real clients: browsers put the hybrid first, older or
# conservative stacks put the classical group first and accept a PQ HRR.
PROFILES: dict[str, tuple[str, ...]] = {
    "pq-first": ("X25519MLKEM768", "X25519"),
    "classical-first": ("X25519", "X25519MLKEM768"),
}


def parse_target(target: str) -> tuple[str, int]:
    """``host``, ``host:port``, ``[v6]:port`` or a bare IPv6 address."""
    if target.startswith("["):
        host, sep, rest = target[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"bad target: {target!r}")
        port_s = rest[1:] if rest else ""
    elif target.count(":") > 1:
        try:
            ipaddress.IPv6Address(target)
        except ValueError:
            raise ValueError(f"bad target: {target!r} (bracket IPv6 with a port)") from None
        host, port_s = target, ""
    else:
        host, _, port_s = target.partition(":")
    if not host:
        raise ValueError(f"bad target: {target!r}")
    if not port_s:
        return host, DEFAULT_PORT
    if not port_s.isdigit() or not 0 < int(port_s) < 65536:
        raise ValueError(f"bad port in target: {target!r}")
    return host, int(port_s)


def pq_capability(hs: Handshake) -> bool | None:
    if hs.ok:
        return True
    if hs.peer_alert in REFUSALS:
        return False
    return None


def capability_evidence(hs: Handshake, engine: str) -> Evidence:
    """Evidence of the forced probe, attached to the verdicts that rest on it."""
    if hs.ok:
        summary = f"forced probe {':'.join(FORCED)}: selected {hs.group}"
    else:
        summary = f"forced probe {':'.join(FORCED)}: refused ({hs.peer_alert or 'no alert'})"
    return Evidence(
        kind=EvidenceKind.SELECTED_GROUP if hs.ok else EvidenceKind.ERROR,
        engine=engine,
        summary=summary,
        data={"offered": list(FORCED), "group": hs.group, "ok": hs.ok, "alert": hs.peer_alert},
    )


class TlsPqNegotiationPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-pq-negotiation",
        version="0.1.0",
        summary="TLS 1.3: is ML-KEM negotiated for real client key-share orders",
        surfaces=frozenset({Surface.TLS}),
        references=(
            "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-2673",
        ),
    )
    profiles: ClassVar[dict[str, tuple[str, ...]]] = PROFILES
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)

    def __init__(self, engine_factory: Callable[[], TlsEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)}")
        host, port = parse_target(ctx.target)
        engine = self._engine_factory()

        forced = engine.handshake(host, port, FORCED, ctx.timeout_s)
        capable = pq_capability(forced)
        proof = None if capable is None else capability_evidence(forced, engine.name)
        for peer in ctx.peer_profiles:
            offered = self.profiles[peer]
            hs = engine.handshake(host, port, offered, ctx.timeout_s)
            obs = tls.Observation(
                peer_profile=peer,
                offered=offered,
                ok=hs.ok,
                group=hs.group,
                hrr=hs.hrr,
                engine=engine.name,
            )
            yield tls.classify(ctx.target, obs, capable, proof)
