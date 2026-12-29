"""tools/inventory_truth.py and inventory_servers.py, without Docker.

The comparison is only worth something if the prober can disagree with the pack.
"""

import importlib
import re
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest

from pqlatte.builtin_packs import tls_inventory

TOOLS = Path(__file__).parents[1] / "tools"


@pytest.fixture
def truth(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(TOOLS))
    return importlib.import_module("inventory_truth")


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(TOOLS))
    return importlib.import_module("inventory_servers")


def server_hello(suite: int, extensions: bytes = b"", version: int = 0x0303) -> bytes:
    body = struct.pack(">H", version) + bytes(32) + b"\x20" + bytes(32)
    body += struct.pack(">HB", suite, 0) + struct.pack(">H", len(extensions)) + extensions
    return b"\x02" + len(body).to_bytes(3) + body


def test_a_hello_offers_one_suite_and_its_lengths_add_up(truth: Any) -> None:
    hello = truth.client_hello(0x0303, [0xC02B], [0x001D])
    assert hello[:3] == b"\x16\x03\x01"
    assert int.from_bytes(hello[3:5]) == len(hello) - 5
    assert int.from_bytes(hello[6:9]) == len(hello) - 9
    # An empty session id, then the suite and the signal of RFC 5746.
    assert hello[43:50] == b"\x00\x00\x04\xc0\x2b\x00\xff"


def test_a_tls13_hello_sends_no_key_share(truth: Any) -> None:
    hello = truth.client_hello(0x0304, [0x1301], [0x11EC])
    assert b"\x00\x33\x00\x02\x00\x00" in hello  # key_share, two bytes: an empty list
    assert b"\x00\x2b\x00\x03\x02\x03\x04" in hello  # supported_versions: TLS 1.3 alone


def test_ssl3_has_no_extensions(truth: Any) -> None:
    hello = truth.client_hello(0x0300, [0x000A], [0x0017])
    assert hello.endswith(b"\x00\x04\x00\x0a\x00\xff\x01\x00")


def test_a_hello_retry_request_names_the_group(truth: Any) -> None:
    extensions = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x11\xec"
    answer = truth.parse_server_hello(server_hello(0x1302, extensions))
    assert (answer.version, answer.suite, answer.group) == (0x0304, 0x1302, 0x11EC)


def test_an_older_server_hello(truth: Any) -> None:
    answer = truth.parse_server_hello(server_hello(0x002F, version=0x0301))
    assert (answer.version, answer.suite, answer.group) == (0x0301, 0x002F, None)


@pytest.mark.parametrize(
    ("reply", "end"),
    [
        (b"\x15\x03\x03\x00\x02\x02\x28", "alert 40"),
        (b"", "closed"),
        (b"\x17\x03\x03\x00\x01\x00", "record type 23"),
    ],
)
def test_what_comes_instead_of_a_server_hello(truth: Any, reply: bytes, end: str) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve() -> None:
            conn, _ = listener.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(reply)

        thread = threading.Thread(target=serve)
        thread.start()
        hello = truth.client_hello(0x0303, [0xC02B], [0x001D])
        assert truth.ask(listener.getsockname(), hello).end == end
        thread.join()


def test_the_lists_of_a_kexinit(truth: Any) -> None:
    lists = [
        "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
        "ssh-ed25519",
        "aes128-ctr",
        "aes128-ctr,3des-cbc",
        "hmac-sha2-256",
        "hmac-sha2-256",
        *["none"] * 2,
        *[""] * 2,
    ]
    payload = b"\x14" + bytes(16) + b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists)
    assert truth.parse_kexinit(payload + bytes(5)) == {
        "kex": ["mlkem768x25519-sha256", "curve25519-sha256"],
        "host-key": ["ssh-ed25519"],
        "cipher": ["aes128-ctr", "3des-cbc"],
        "mac": ["hmac-sha2-256"],
    }
    with pytest.raises(ValueError, match="KEXINIT"):
        truth.parse_kexinit(b"\x01")


def test_differences_go_both_ways(truth: Any) -> None:
    def check(ids: list[str], **more: Any) -> dict[str, Any]:
        data = {"profile": "tls1.2", "suites": [{"id": i} for i in ids], **more}
        return {"kind": "inventory", "summary": "x", "data": data}

    known = {"tls1.2": {"0xC0,0x2B"}}
    assert truth.differences([check(["0xC0,0x2B"])], known) == []
    assert truth.differences([check([])], known) == ["tls1.2: missing 0xC0,0x2B"]
    assert truth.differences([check(["0xC0,0x2B", "0x00,0x0A"])], known) == [
        "tls1.2: not accepted 0x00,0x0A"
    ]
    assert truth.differences([check(["0xC0,0x2B"], complete=False)], known) == ["unsure: x"]


def test_the_prober_covers_every_profile_of_the_pack(truth: Any) -> None:
    assert {*truth.VERSIONS, tls_inventory.GROUPS} == set(tls_inventory.PROFILES)
    assert truth.suite_id(0xC02B) == "0xC0,0x2B"


def test_every_server_has_its_files(servers: Any, tmp_path: Path) -> None:
    servers.prepare(tmp_path)
    for name, server in servers.SERVERS.items():
        text = f"{server.command} {server.options.replace('{t}', '/t')}"
        for file in re.findall(r"/t/([\w.-]+)", " ".join((text, *servers.FILES.values()))):
            assert (tmp_path / file).exists(), (name, file)
        if server.image.startswith(servers.BUILT):
            assert server.image.rpartition(":")[2] in servers.PACKAGES


def test_a_server_that_does_not_start_is_named_not_left_out(
    servers: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refuse(*_: str) -> str:
        raise RuntimeError("no such image")

    monkeypatch.setattr(servers.server_images, "docker", refuse)
    row = servers.examine("nginx:latest", tmp_path)
    assert row == "| nginx:latest | not tested: RuntimeError: no such image |"
