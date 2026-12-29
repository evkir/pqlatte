"""Ask one client about honest and changed ML-KEM ciphertexts in turn.

The client packs send one honest handshake and then the changed ones. A client
that breaks off now and then for a reason of its own would look as if it had
rejected them. This tool puts an honest handshake before every changed one and
prints what the engine saw on each connection, so a rejection counts only next
to handshakes that finish:

    python tools/client_control.py tls X25519MLKEM768 -- \\
        gnutls-cli --insecure -p {port} \\
        --priority 'NORMAL:-GROUP-ALL:+GROUP-X25519-MLKEM768' 127.0.0.1

{port} is replaced. The client is started again whenever it has ended. A
TLS connection on which it sends nothing, as browsers open them in advance, is
not counted. It listens on 127.0.0.1 only. Exit code 0: every honest handshake
finished and every changed one was refused; 1: anything else.
"""

import argparse
import socket
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from contextlib import closing

from pqlatte import client_fo
from pqlatte.client_fo import Reaction
from pqlatte.engines import ssh_server, tls13_server

Probe = tuple[int, int]
# An open connection and the probe for it, to what the client did and how we know.
Answer = Callable[[socket.socket, Probe | None], tuple[Reaction, str]]
Seen = Counter[tuple[str, Reaction, str]]


def answerer(surface: str, mechanism: str) -> Answer:
    # One certificate or host key for the whole run: a client may remember it.
    certificate = tls13_server.self_signed()
    keys = ssh_server.HostKeys()

    def answer(conn: socket.socket, probe: Probe | None) -> tuple[Reaction, str]:
        try:
            if surface == "tls":
                tls = tls13_server.handshake(conn, mechanism, probe, certificate)
                return tls.reaction, tls.detail
            ssh = ssh_server.handshake(conn, mechanism, probe, keys)
            return ssh.reaction, ssh.detail
        except (tls13_server.ProtocolError, ssh_server.ProtocolError, OSError) as exc:
            return Reaction.UNCLEAR, str(exc)

    return answer


def _speaks(conn: socket.socket) -> bool:
    """Whether the client sends anything at all."""
    try:
        return bool(conn.recv(1, socket.MSG_PEEK))
    except OSError:
        return False


def run(  # noqa: PLR0913 - all six are the caller's
    listener: socket.socket,
    start: Callable[[], subprocess.Popen[bytes]],
    answer: Answer,
    probes: tuple[Probe, ...],
    *,
    timeout_s: float,
    client_first: bool,
) -> Seen:
    """One honest handshake before every probe, until all are done or the time is up."""
    todo: list[Probe | None] = [x for probe in probes for x in (None, probe)]
    seen: Seen = Counter()
    client: subprocess.Popen[bytes] | None = None
    deadline = time.monotonic() + timeout_s * len(todo)
    listener.settimeout(0.1)
    try:
        while todo and time.monotonic() < deadline:
            if client is None or client.poll() is not None:
                client = start()
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            with closing(conn):
                conn.settimeout(timeout_s)
                if client_first and not _speaks(conn):
                    continue
                probe = todo.pop(0)
                reaction, detail = answer(conn, probe)
            seen["honest" if probe is None else "changed", reaction, detail] += 1
    finally:
        if client is not None and client.poll() is None:
            client.kill()
            client.wait()
    return seen


def verdict(seen: Seen, count: int) -> bool:
    """Every honest handshake finished and every changed ciphertext was refused."""
    finished = sum(n for (kind, r, _), n in seen.items() if (kind, r) == ("honest", "finished"))
    refused = sum(n for (kind, r, _), n in seen.items() if (kind, r) == ("changed", "aborted"))
    return finished == refused == count


def main() -> int:
    parser = argparse.ArgumentParser(description="honest and changed ciphertexts in turn")
    parser.add_argument("surface", choices=("tls", "ssh"))
    parser.add_argument("mechanism", help="such as X25519MLKEM768 or mlkem768x25519-sha256")
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("command", nargs="+", help="the client, after --, with {port}")
    args = parser.parse_args()
    known = tls13_server.groups() if args.surface == "tls" else ssh_server.algorithms()
    if args.mechanism not in known:
        parser.error(f"unknown mechanism {args.mechanism} (use {', '.join(known)})")
    probes = client_fo.probes(client_fo.level_of(args.mechanism), args.pairs)

    with closing(socket.create_server(("127.0.0.1", 0))) as listener:
        port = str(listener.getsockname()[1])
        argv = [word.replace("{port}", port) for word in args.command]

        def start() -> subprocess.Popen[bytes]:
            quiet = subprocess.DEVNULL
            # The person who runs this tool typed the command.
            return subprocess.Popen(argv, stdin=quiet, stdout=quiet, stderr=quiet)  # noqa: S603

        answer = answerer(args.surface, args.mechanism)
        # An SSH client may wait for the server's first line, a TLS client never does.
        seen = run(
            listener,
            start,
            answer,
            probes,
            timeout_s=args.timeout,
            client_first=args.surface == "tls",
        )
    for (kind, reaction, detail), count in sorted(seen.items(), reverse=True):
        print(f"{kind}\t{count}\t{reaction}\t{detail}")
    missing = 2 * args.pairs - sum(seen.values())
    if missing:
        print(f"{missing} handshakes missing: the client did not connect often enough")
    return 0 if verdict(seen, args.pairs) else 1


if __name__ == "__main__":
    sys.exit(main())
