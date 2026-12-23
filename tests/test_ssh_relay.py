import socket
import threading
from collections.abc import Callable

import pytest

from pqlatte.engines.ssh_relay import NEWKEYS, HandshakeFilter, HandshakeRelay

VERSION = b"SSH-2.0-test\r\n"


def packet(message: int, body: bytes = b"") -> bytes:
    payload = bytes([message]) + body
    padding = 8
    size = 1 + len(payload) + padding
    return size.to_bytes(4) + bytes([padding]) + payload + b"\0" * padding


HANDSHAKE = VERSION + packet(20, b"lists") + packet(31, b"\x15" * 40) + packet(NEWKEYS)
SECRET = b"encrypted login request"


@pytest.mark.parametrize("step", [1, 7, 4096])
def test_filter_stops_after_newkeys_however_the_bytes_arrive(step: int) -> None:
    data = b"hello\r\n" + HANDSHAKE + SECRET
    passing = HandshakeFilter()
    out = b"".join(passing.feed(data[i : i + step]) for i in range(0, len(data), step))
    assert out == b"hello\r\n" + HANDSHAKE
    assert passing.done


def test_filter_gives_up_on_endless_input() -> None:
    with pytest.raises(ConnectionError, match="not an SSH handshake"):
        HandshakeFilter().feed(b"x" * ((1 << 20) + 1))


def serve(answer: Callable[[socket.socket], None]) -> tuple[int, threading.Thread]:
    listener = socket.create_server(("127.0.0.1", 0))

    def run() -> None:
        with listener, listener.accept()[0] as peer:
            peer.settimeout(5)
            answer(peer)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return listener.getsockname()[1], thread


def read_all(sock: socket.socket) -> bytes:
    out = b""
    while data := sock.recv(4096):
        out += data
    return out


def test_relay_hides_everything_after_the_key_exchange() -> None:
    received: list[bytes] = []

    def server(peer: socket.socket) -> None:
        peer.sendall(HANDSHAKE)
        received.append(read_all(peer))

    port, thread = serve(server)
    with HandshakeRelay(["127.0.0.1"], port, 5) as relay:
        with socket.create_connection(("127.0.0.1", relay.port), 5) as client:
            client.sendall(HANDSHAKE + SECRET)
            assert read_all(client) == HANDSHAKE
        thread.join(5)
    assert received == [HANDSHAKE]
    assert relay.error is None


def test_relay_passes_on_a_refusal() -> None:
    port, _ = serve(lambda peer: peer.sendall(b"Not allowed at this time\r\n"))
    with (
        HandshakeRelay(["127.0.0.1"], port, 5) as relay,
        socket.create_connection(("127.0.0.1", relay.port), 5) as client,
    ):
        assert read_all(client) == b"Not allowed at this time\r\n"


def test_relay_reports_an_unreachable_server() -> None:
    with socket.create_server(("127.0.0.1", 0)) as unused:
        port = unused.getsockname()[1]
    with (
        HandshakeRelay(["127.0.0.1"], port, 5) as relay,
        socket.create_connection(("127.0.0.1", relay.port), 5) as client,
    ):
        assert read_all(client) == b""
    assert relay.error == "Connection refused"


def test_relay_tries_the_next_address() -> None:
    port, _ = serve(lambda peer: peer.sendall(b"hi\r\n"))  # on 127.0.0.1 only
    with (
        HandshakeRelay(["127.0.0.2", "127.0.0.1"], port, 5) as relay,
        socket.create_connection(("127.0.0.1", relay.port), 5) as client,
    ):
        assert read_all(client) == b"hi\r\n"
    assert relay.error is None


def test_relay_ends_without_a_client() -> None:
    with HandshakeRelay(["127.0.0.1"], 1, 5) as relay:
        pass
    assert relay.error is None
