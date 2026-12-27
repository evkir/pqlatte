"""TLS client: a changed ML-KEM ciphertext must break the handshake.

The pack listens, because the peer that decapsulates in TLS 1.3 is the
client. It answers one honest handshake as a control, then one handshake per
probe, each with a single bit of the ML-KEM ciphertext flipped in a place
where the decrypted message survives. A correct client derives the rejection
key of FIPS 203 and cannot read our flight; a client that skipped the
re-encryption check reads it, and that is the failure.

The client has to connect once per handshake, so a run needs
``--timeout`` long enough for it to come back, and a client that gives up
earlier leaves the check unclear rather than passed.

What this cannot see is in :mod:`pqlatte.client_fo`: a client that answers a
changed ciphertext with a key of its own, rather than the honest one, aborts
exactly like a correct client. Only a library harness separates those, which
is what ``mlkem-implicit-rejection`` is for.
"""

import socket
from collections.abc import Iterable, Iterator
from contextlib import closing
from typing import ClassVar

from pqlatte import client_fo, targets
from pqlatte.client_fo import ClientScan, Probe, Reaction
from pqlatte.engines import tls13_server
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 4433
# Each probe costs the client one connection, so this stays small. Both ends
# of c2 are covered, which is what reaches the tail wolfSSL AVX2 skips.
PROBES = 8
# The client reconnects once per probe, often straight away; a backlog of one
# would refuse the next connection while we are still answering this one.
BACKLOG = 8
ENGINE = "pqlatte-tls13-server"

__all__ = ["TlsClientRejectionPack", "digests"]


def digests(checks: Iterable[Evidence]) -> dict[str, str]:
    """Group -> one stable line per scan, for ground truth."""
    out: dict[str, str] = {}
    for evidence in checks:
        scan = ClientScan.model_validate(evidence.data)
        out[scan.group] = client_fo.digest(scan)
    return out


class TlsClientRejectionPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-client-rejection",
        version="0.1.0",
        summary="TLS client: a changed ML-KEM ciphertext must break the handshake",
        surfaces=frozenset({Surface.TLS_CLIENT}),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-10097",
            "https://datatracker.ietf.org/doc/draft-kwiatkowski-tls-ecdhe-mlkem/",
        ),
    )
    default_port: ClassVar[int | None] = DEFAULT_PORT
    default_profiles: ClassVar[tuple[str, ...]] = ("X25519MLKEM768",)
    # It hands the client a ciphertext it changed on purpose.
    opt_in: ClassVar[bool] = True
    activity: ClassVar[Activity] = Activity.ACTIVE

    def __init__(self, probes: int = PROBES) -> None:
        self._probes = probes

    def run(self, ctx: RunContext) -> Iterator[Result]:
        known = set(tls13_server.groups())
        unknown = sorted(set(ctx.peer_profiles) - known)
        if unknown:
            allowed = ", ".join(sorted(known))
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {allowed})")
        host, port = targets.client_bind(ctx.target, DEFAULT_PORT)
        certificate = tls13_server.self_signed()
        failed: list[Evidence] = []
        with closing(_listener(host, port, ctx.timeout_s)) as listener:
            for peer in ctx.peer_profiles:
                evidence = _evidence(self._scan(listener, peer, ctx, certificate))
                yield evidence
                if evidence.outcome is Outcome.FAILED:
                    failed.append(evidence)
        if failed:
            yield _vulnerability(ctx.target, failed)

    def _scan(
        self,
        listener: socket.socket,
        group: str,
        ctx: RunContext,
        certificate: tls13_server.Certificate,
    ) -> ClientScan:
        level = client_fo.level_of(group)
        control = _one(listener, group, None, ctx, certificate)
        results: list[Probe] = []
        if control.reaction is Reaction.FINISHED:
            for position, mask in client_fo.probes(level, self._probes):
                outcome = _one(listener, group, (position, mask), ctx, certificate)
                results.append(Probe(position=position, mask=mask, reaction=outcome.reaction))
        return ClientScan(
            group=group, level=level, control=control.reaction, results=tuple(results)
        )


def _listener(host: str, port: int, timeout_s: float) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(BACKLOG)
    sock.settimeout(timeout_s)
    return sock


def _one(
    listener: socket.socket,
    group: str,
    probe: tuple[int, int] | None,
    ctx: RunContext,
    certificate: tls13_server.Certificate,
) -> tls13_server.Outcome:
    """One connection from the client, answered once."""
    ctx.before_connection()
    try:
        conn, _ = listener.accept()
    except OSError as exc:
        return tls13_server.Outcome(Reaction.UNCLEAR, f"no client connected: {exc}")
    conn.settimeout(ctx.timeout_s)
    with closing(conn):
        try:
            return tls13_server.handshake(conn, group, probe, certificate)
        except (tls13_server.ProtocolError, OSError) as exc:
            return tls13_server.Outcome(Reaction.UNCLEAR, f"the handshake broke off: {exc}")


def _evidence(scan: ClientScan) -> Evidence:
    if not scan.usable:
        return Evidence(
            kind=EvidenceKind.ERROR,
            engine=ENGINE,
            outcome=Outcome.OBSERVED,
            summary=(
                f"{scan.group}: not checked, the control handshake did not finish ({scan.control})"
            ),
            data=scan.model_dump(mode="json"),
        )
    if scan.accepted:
        where = ", ".join(str(p) for p in scan.accepted)
        summary = (
            f"{scan.group}: the client accepted a changed ciphertext"
            f" at byte {where}; implicit rejection broken"
        )
    else:
        summary = f"{scan.group}: {scan.checked} changed ciphertexts, all rejected"
    return Evidence(
        kind=EvidenceKind.REJECTION,
        engine=ENGINE,
        outcome=Outcome.FAILED if scan.accepted else Outcome.PASSED,
        summary=summary,
        data=scan.model_dump(mode="json"),
    )


def _vulnerability(target: str, failed: list[Evidence]) -> Vulnerability:
    groups = ", ".join(str(Evidence.model_validate(e).data["group"]) for e in failed)
    return Vulnerability(
        id="mlkem-client-rejection",
        title=f"TLS client accepts a changed ML-KEM ciphertext ({groups})",
        target=target,
        severity=Severity.HIGH,
        evidence=tuple(failed),
        references=TlsClientRejectionPack.info.references[:2],
    )
