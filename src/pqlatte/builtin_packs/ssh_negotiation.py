"""SSH PQ key exchange: does a server end up on a PQ hybrid for real clients?

In SSH the client's KexAlgorithms order decides. One forced probe offers only
PQ hybrids to learn whether the server can do PQ at all; then each realistic
client order is replayed. A PQ-capable server that shares none of an older
client's PQ choices (for example ML-KEM only against an sntrup-first client)
falls back to curve25519: SUPPORTED, not NEGOTIATED. The same goes for a server
whose only PQ hybrid is one no default client offers (mlkem768nistp256-sha256).
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import targets, tls
from pqlatte.engines.openssh import KexResult, OpenSSHEngine, SshEngine
from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.ssh import PQ_KEX

DEFAULT_PORT = 22
FORCED: tuple[str, ...] = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)

# OpenSSH 9.9+ default order puts ML-KEM first; 9.0 to 9.8 clients (still
# common in LTS distributions) offer only sntrup761 as their PQ choice.
PROFILES: dict[str, tuple[str, ...]] = {
    "mlkem-first": (*FORCED, "curve25519-sha256"),
    "sntrup-first": ("sntrup761x25519-sha512@openssh.com", "curve25519-sha256"),
}


def advertised(r: KexResult) -> list[str]:
    """PQ hybrids in the server's own list, including ones this client cannot offer."""
    return [k for k in r.server_kex if k in PQ_KEX]


def pq_capability(r: KexResult) -> bool | None:
    if r.ok:
        return True
    # Without a common key exchange the server's own list decides.
    return bool(advertised(r)) if r.refused else None


def capability_evidence(r: KexResult, engine: str) -> Evidence:
    """Evidence of the forced probe, attached to the verdicts that rest on it."""
    if r.ok:
        outcome = f"selected {r.kex}"
    elif advertised(r):
        outcome = f"no key exchange, but the server lists {','.join(advertised(r))}"
    else:
        outcome = "refused (no common key exchange)"
    return Evidence(
        kind=EvidenceKind.SELECTED_GROUP if r.ok else EvidenceKind.ERROR,
        engine=engine,
        summary=f"forced probe {','.join(FORCED)}: {outcome}",
        data={
            "offered": list(FORCED),
            "kex": r.kex,
            "ok": r.ok,
            "server_kex": list(r.server_kex),
        },
    )


class SshPqKexPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="ssh-pq-kex",
        version="0.2.0",
        summary="SSH: is a PQ hybrid key exchange negotiated for real client orders",
        surfaces=frozenset({Surface.SSH}),
        references=(
            "https://www.rfc-editor.org/rfc/rfc10042",
            "https://www.openssh.com/pq.html",
        ),
    )
    profiles: ClassVar[dict[str, tuple[str, ...]]] = PROFILES
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT

    def __init__(self, engine_factory: Callable[[], SshEngine] = OpenSSHEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Finding]:
        unknown = sorted(set(ctx.peer_profiles) - self.profiles.keys())
        if unknown:
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)}")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)

        ctx.before_connection()
        forced = engine.key_exchange(host, port, FORCED, ctx.timeout_s)
        capable = pq_capability(forced)
        proof = None if capable is None else capability_evidence(forced, engine.name)
        for peer in ctx.peer_profiles:
            offered = self.profiles[peer]
            ctx.before_connection()
            r = engine.key_exchange(host, port, offered, ctx.timeout_s)
            obs = tls.Observation(
                peer_profile=peer,
                offered=offered,
                ok=r.ok,
                group=r.kex,
                engine=engine.name,
                pq_names=PQ_KEX,
            )
            yield tls.classify(ctx.target, obs, capable, proof)
