"""A loopback relay that ends an SSH connection once the keys are exchanged.

``ssh`` cannot be told to stop there: it goes on to ask for a login. A server
logs that as an attempt by an unknown user, and OpenSSH 9.8 and newer blocks the
address after a few of them (PerSourcePenalties). So ssh talks to this relay,
which passes everything up to and including each side's SSH_MSG_NEWKEYS, the last
message in the clear, and nothing after it.
"""

import selectors
import socket
import threading
from collections.abc import Sequence
from types import TracebackType
from typing import Self

NEWKEYS = 21
_CHUNK = 65536
_MAX_UNIT = 1 << 20  # far above any packet of a key exchange


class HandshakeFilter:
    """One direction: the version line, then packets, up to NEWKEYS (RFC 4253)."""

    def __init__(self) -> None:
        self.done = False
        self._buffer = b""
        self._banner_seen = False

    def feed(self, data: bytes) -> bytes:
        """The part of ``data`` to pass on; an incomplete line or packet waits."""
        if self.done:
            return b""
        self._buffer += data
        if len(self._buffer) > _MAX_UNIT:
            raise ConnectionError("not an SSH handshake")
        out = b""
        while not self.done and (size := self._unit()):
            out += self._buffer[:size]
            self._buffer = self._buffer[size:]
        return out

    def _unit(self) -> int:
        """Length of the next complete line or packet, 0 if there is none yet."""
        buf = self._buffer
        if not self._banner_seen:
            # A server may send other lines before its version.
            end = buf.find(b"\n") + 1
            self._banner_seen = end > 0 and buf.startswith(b"SSH-")
            return end
        # length (4) of the rest: padding length (1), message type (1), ...
        size = 4 + int.from_bytes(buf[:4])
        if len(buf) < 6 or len(buf) < size:
            return 0
        self.done = buf[5] == NEWKEYS
        return size


class HandshakeRelay:
    """Listens on a loopback port for one client and connects it to the first host that answers."""

    def __init__(self, hosts: Sequence[str], port: int, timeout_s: float) -> None:
        self.error: str | None = None  # why the server could not be reached
        self._hosts = hosts
        self._port = port
        self._timeout_s = timeout_s
        self._listener = socket.create_server(("127.0.0.1", 0), backlog=1)
        self._listener.settimeout(0.1)
        self.port: int = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        self._thread.join(self._timeout_s + 1)
        self._listener.close()

    def _accept(self) -> socket.socket | None:
        while not self._stop.is_set():
            try:
                return self._listener.accept()[0]
            except TimeoutError:
                continue
        return None

    def _serve(self) -> None:
        client = self._accept()
        if client is None:
            return
        with client:
            server = self._reach()
            if server is None:
                return
            with server:
                self._relay(client, server)
            # Closing with unread input would reset the connection and could cost
            # the client the last message, so read until it hangs up.
            self._drain(client)

    def _reach(self) -> socket.socket | None:
        for host in self._hosts:
            try:
                server = socket.create_connection((host, self._port), self._timeout_s)
            except OSError as exc:
                self.error = exc.strerror or str(exc)
            else:
                self.error = None
                return server
        return None

    def _relay(self, client: socket.socket, server: socket.socket) -> None:
        ways = {client: (server, HandshakeFilter()), server: (client, HandshakeFilter())}
        with selectors.DefaultSelector() as ready:
            for source in ways:
                ready.register(source, selectors.EVENT_READ)
            while not all(f.done for _, f in ways.values()):
                if self._stop.is_set():
                    return
                for key, _ in ready.select(timeout=0.1):
                    source = client if key.fileobj is client else server
                    sink, passing = ways[source]
                    try:
                        data = source.recv(_CHUNK)
                        sink.sendall(passing.feed(data))
                    except OSError:
                        return
                    if not data:
                        return

    def _drain(self, client: socket.socket) -> None:
        try:
            client.shutdown(socket.SHUT_WR)
            client.settimeout(self._timeout_s)
            while not self._stop.is_set() and client.recv(_CHUNK):
                pass
        except OSError:
            return
