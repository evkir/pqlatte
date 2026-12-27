"""The listening side shared by the packs that question a client.

Both client packs do the same thing around their protocol: bind once, take
one connection for the control and one for each probe, and turn what the
client did into a :class:`pqlatte.client_fo.ClientScan`. Only the answer
differs, so each pack passes a callable that speaks its protocol on an open
socket and says how the client reacted.
"""

import socket
from collections.abc import Callable
from contextlib import closing

from pqlatte import client_fo
from pqlatte.client_fo import ClientScan, Probe, Reaction
from pqlatte.packs import RunContext

# The client reconnects once per probe, often straight away; a backlog of one
# would refuse the next connection while we are still answering this one.
BACKLOG = 8

# An open connection, the mechanism under test and the probe to apply.
Answer = Callable[[socket.socket, str, tuple[int, int] | None], Reaction]

__all__ = ["BACKLOG", "Answer", "listen", "scan"]


def listen(host: str, port: int, timeout_s: float) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(BACKLOG)
    sock.settimeout(timeout_s)
    return sock


def _one(
    listener: socket.socket,
    mechanism: str,
    probe: tuple[int, int] | None,
    ctx: RunContext,
    answer: Answer,
) -> Reaction:
    """One connection from the client, answered once."""
    ctx.before_connection()
    try:
        conn, _ = listener.accept()
    except OSError:
        return Reaction.UNCLEAR
    conn.settimeout(ctx.timeout_s)
    with closing(conn):
        return answer(conn, mechanism, probe)


def scan(
    listener: socket.socket,
    mechanism: str,
    ctx: RunContext,
    answer: Answer,
    count: int,
) -> ClientScan:
    """The control handshake, then one probe at a time while it is worth it."""
    level = client_fo.level_of(mechanism)
    control = _one(listener, mechanism, None, ctx, answer)
    results: list[Probe] = []
    if control is Reaction.FINISHED:
        for position, mask in client_fo.probes(level, count):
            reaction = _one(listener, mechanism, (position, mask), ctx, answer)
            results.append(Probe(position=position, mask=mask, reaction=reaction))
    return ClientScan(group=mechanism, level=level, control=control, results=tuple(results))
