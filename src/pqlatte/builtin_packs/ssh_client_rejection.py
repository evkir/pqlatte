"""SSH client: a changed ML-KEM ciphertext must break the key exchange.

The hybrid key exchanges of RFC 10042 have the server encapsulate, so in SSH
too it is the client that decapsulates. The pack listens, answers one honest
key exchange as a control, then one per probe with a single bit of the
ML-KEM ciphertext flipped where the decrypted message survives. The shared
secret goes into the exchange hash the server signs, so a correct client
derives the rejection key of FIPS 203, computes a different hash and refuses
the signature. A client that skipped the re-encryption check agrees with us
and sends its first encrypted packet, and that is the failure.

Same limits as ``tls-client-rejection``: the client must connect once per
probe, and a client that answers with a key of its own rather than the
honest one aborts exactly like a correct one, which only a library harness
can tell apart. ``mlkem-implicit-rejection`` is that harness.
"""

import socket
from collections.abc import Iterable, Iterator
from contextlib import closing
from functools import partial
from typing import ClassVar

from pqlatte import client_fo, client_probe, targets
from pqlatte.client_fo import ClientScan, Reaction
from pqlatte.engines import ssh_server
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 2222
# Each probe costs the client one connection, so this stays small. Both ends
# of c2 are covered, which is what reaches the tail wolfSSL AVX2 skips.
PROBES = 8
ENGINE = "pqlatte-ssh-server"

__all__ = ["SshClientRejectionPack", "digests"]


def digests(checks: Iterable[Evidence]) -> dict[str, str]:
    """Key exchange -> one stable line per scan, for ground truth."""
    out: dict[str, str] = {}
    for evidence in checks:
        scan = ClientScan.model_validate(evidence.data)
        out[scan.group] = client_fo.digest(scan)
    return out


class SshClientRejectionPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="ssh-client-rejection",
        version="0.1.0",
        summary="SSH client: a changed ML-KEM ciphertext must break the key exchange",
        surfaces=frozenset({Surface.SSH_CLIENT}),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://nvd.nist.gov/vuln/detail/CVE-2026-10097",
            "https://www.rfc-editor.org/rfc/rfc10042.html",
        ),
    )
    default_port: ClassVar[int | None] = DEFAULT_PORT
    default_profiles: ClassVar[tuple[str, ...]] = ("mlkem768x25519-sha256",)
    # It hands the client a ciphertext it changed on purpose.
    opt_in: ClassVar[bool] = True
    activity: ClassVar[Activity] = Activity.ACTIVE

    def __init__(self, probes: int = PROBES) -> None:
        self._probes = probes

    def run(self, ctx: RunContext) -> Iterator[Result]:
        known = set(ssh_server.algorithms())
        unknown = sorted(set(ctx.peer_profiles) - known)
        if unknown:
            allowed = ", ".join(sorted(known))
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {allowed})")
        host, port = targets.client_bind(ctx.target, DEFAULT_PORT)
        answer = partial(_answer, keys=ssh_server.HostKeys())
        failed: list[Evidence] = []
        with closing(client_probe.listen(host, port, ctx.timeout_s)) as listener:
            for peer in ctx.peer_profiles:
                scan = client_probe.scan(listener, peer, ctx, answer, self._probes)
                evidence = _evidence(scan)
                yield evidence
                if evidence.outcome is Outcome.FAILED:
                    failed.append(evidence)
        if failed:
            yield _vulnerability(ctx.target, failed)


def _answer(
    conn: socket.socket,
    kex: str,
    probe: tuple[int, int] | None,
    keys: ssh_server.HostKeys,
) -> Reaction:
    try:
        return ssh_server.handshake(conn, kex, probe, keys).reaction
    except (ssh_server.ProtocolError, OSError):
        return Reaction.UNCLEAR


def _evidence(scan: ClientScan) -> Evidence:
    if not scan.usable:
        return Evidence(
            kind=EvidenceKind.ERROR,
            engine=ENGINE,
            outcome=Outcome.OBSERVED,
            summary=(
                f"{scan.group}: not checked, the control exchange did not finish ({scan.control})"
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
    names = ", ".join(str(Evidence.model_validate(e).data["group"]) for e in failed)
    return Vulnerability(
        id="mlkem-client-rejection",
        title=f"SSH client accepts a changed ML-KEM ciphertext ({names})",
        target=target,
        severity=Severity.HIGH,
        evidence=tuple(failed),
        references=SshClientRejectionPack.info.references[:2],
    )
