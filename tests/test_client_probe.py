import socket
import threading
import time

import pytest

from pqlatte import client_fo, client_probe
from pqlatte.client_fo import ClientScan, Reaction
from pqlatte.packs import RunContext

MECHANISM = "X25519MLKEM768"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def _knock(port: int, times: int) -> threading.Thread:
    """A client that only connects: the scan under test answers nothing real."""

    def connect() -> None:
        deadline = time.monotonic() + 10
        for _ in range(times):
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        break
                except OSError:
                    time.sleep(0.02)

    thread = threading.Thread(target=connect, daemon=True)
    thread.start()
    return thread


def _scan(
    reactions: list[Reaction], count: int = 2
) -> tuple[ClientScan, list[tuple[int, int] | None]]:
    seen: list[tuple[int, int] | None] = []

    def answer(conn: socket.socket, mechanism: str, probe: tuple[int, int] | None) -> Reaction:
        seen.append(probe)
        return reactions[len(seen) - 1]

    port = _free_port()
    thread = _knock(port, len(reactions))
    ctx = RunContext(target=f"client:127.0.0.1:{port}", peer_profiles=(MECHANISM,), timeout_s=5.0)
    with client_probe.listen("127.0.0.1", port, ctx.timeout_s) as listener:
        scan = client_probe.scan(listener, MECHANISM, ctx, answer, count)
    thread.join(5)
    return scan, seen


def test_the_listener_binds_ipv6_when_the_address_is_ipv6() -> None:
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:  # pragma: no cover - a host without IPv6
        pytest.skip("this host has no IPv6")
    probe.close()
    with client_probe.listen("::1", 0, 1.0) as sock:
        assert sock.family is socket.AF_INET6


def test_the_control_comes_first_and_then_every_probe() -> None:
    scan, seen = _scan([Reaction.FINISHED, Reaction.ABORTED, Reaction.ABORTED])
    assert seen == [None, *client_fo.probes(768, 2)]
    assert scan.passed
    assert scan.checked == 2


def test_a_control_that_did_not_finish_stops_the_scan() -> None:
    scan, seen = _scan([Reaction.ABORTED])
    assert seen == [None]
    assert not scan.usable
    assert scan.results == ()


def test_a_client_that_never_connects_is_unclear() -> None:
    ctx = RunContext(target="client:127.0.0.1:1", peer_profiles=(MECHANISM,), timeout_s=0.2)
    port = _free_port()

    def answer(conn: socket.socket, mechanism: str, probe: tuple[int, int] | None) -> Reaction:
        raise AssertionError("nothing should have connected")

    with client_probe.listen("127.0.0.1", port, ctx.timeout_s) as listener:
        scan = client_probe.scan(listener, MECHANISM, ctx, answer, 1)
    assert scan.control is Reaction.UNCLEAR
    assert not scan.usable
