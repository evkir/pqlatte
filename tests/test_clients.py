"""Client profiles against ClientHellos recorded from the real clients."""

import os
import shutil
import socket
import threading
from pathlib import Path

import pytest

from pqlatte.clients import CLIENTS
from pqlatte.engines import EngineUnavailable
from pqlatte.engines.openssl import OpenSSLEngine
from pqlatte.tls import PQ_GROUPS, Offer
from tests.client_hello import parse_offer

CAPTURES = Path(__file__).parent / "fixtures" / "client_hello"


def test_capture_basis_means_a_recorded_client_hello() -> None:
    captured = {n for n, c in CLIENTS.items() if c.basis == "capture"}
    assert captured == {p.stem for p in CAPTURES.glob("*.bin")}


@pytest.mark.parametrize("name", sorted(p.stem for p in CAPTURES.glob("*.bin")))
def test_profile_equals_the_recorded_offer(name: str) -> None:
    assert CLIENTS[name].offer == parse_offer((CAPTURES / f"{name}.bin").read_bytes())


def test_every_client_offers_pq_and_names_its_source() -> None:
    for client in CLIENTS.values():
        assert set(client.offer.groups) & PQ_GROUPS
        assert client.source
        assert client.versions


def _engine() -> OpenSSLEngine | None:
    try:
        return OpenSSLEngine(os.environ.get("PQLATTE_OPENSSL") or shutil.which("openssl"))
    except EngineUnavailable:
        return None


def _sent_by(engine: OpenSSLEngine, offer: Offer) -> Offer:
    """Let the engine connect to a listener and read back what it sent."""
    got: list[bytes] = []

    def accept(srv: socket.socket) -> None:
        conn, _ = srv.accept()
        with conn, conn.makefile("rb") as f:
            header = f.read(5)
            got.append(f.read(int.from_bytes(header[3:], "big")))

    with socket.create_server(("127.0.0.1", 0)) as srv:
        srv.settimeout(10)
        t = threading.Thread(target=accept, args=(srv,))
        t.start()
        engine.handshake("127.0.0.1", srv.getsockname()[1], offer, timeout_s=10)
        t.join()
    return parse_offer(got[0])


@pytest.mark.skipif(_engine() is None, reason="needs OpenSSL 3.5+")
@pytest.mark.parametrize("name", sorted(CLIENTS))
def test_engine_puts_the_profile_on_the_wire(name: str) -> None:
    engine = _engine()
    assert engine is not None
    offer = CLIENTS[name].offer
    assert _sent_by(engine, offer) == offer
