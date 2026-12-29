"""What a server accepts, found without OpenSSL or ssh: the other side of a comparison.

``tls-inventory`` and ``ssh-inventory`` leave every connection to OpenSSL and OpenSSH, and so
they share the blind spots of those. This module writes its own ClientHello, a valid one, with
a single cipher suite or group per connection, and reads the server's SSH lists itself. It
stops at the ServerHello and judges nothing.

Slow (some 2100 connections per TLS server) and only for servers of your own:
tools/inventory_servers.py starts them.
"""

import os
import socket
import struct
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

TIMEOUT_S = 8.0
WORKERS = 4
TLS13 = 0x0304
VERSIONS = {"ssl3": 0x0300, "tls1.0": 0x0301, "tls1.1": 0x0302, "tls1.2": 0x0303, "tls1.3": TLS13}
# The IANA registry in blocks, with numbers that are not assigned. 0x00FF is no suite.
SUITES = (
    *range(0x0001, 0x00FF),
    *range(0xC001, 0xC103),
    *range(0xCC13, 0xCC16),
    *range(0xCCA8, 0xCCAF),
    *range(0xD001, 0xD006),
)
# With the two SM4 suites of RFC 8998.
SUITES_13 = (*range(0x1301, 0x1308), 0x00C6, 0x00C7)
GROUPS = {
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "SecP384r1MLKEM1024": 0x11ED,
    "curveSM2MLKEM768": 0x11EE,
    "MLKEM512": 0x0200,
    "MLKEM768": 0x0201,
    "MLKEM1024": 0x0202,
    "X25519Kyber768Draft00": 0x6399,
    "SecP256r1Kyber768Draft00": 0x639A,
    "X25519": 0x001D,
    "X448": 0x001E,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
    "secp521r1": 0x0019,
    "brainpoolP256r1tls13": 0x001F,
    "brainpoolP384r1tls13": 0x0020,
    "brainpoolP512r1tls13": 0x0021,
    "curveSM2": 0x0029,
    "ffdhe2048": 0x0100,
    "ffdhe3072": 0x0101,
    "ffdhe4096": 0x0102,
    "ffdhe6144": 0x0103,
    "ffdhe8192": 0x0104,
}
CURVES = (0x001D, 0x0017, 0x001E, 0x0018, 0x0019, *range(1, 0x17), 0x001A, 0x001B, 0x001C)
# ECDSA, EdDSA, RSA-PSS, RSA, DSA and ML-DSA, down to SHA-1.
SIGNATURES = (
    *(0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081A, 0x081B, 0x081C),
    *(0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601),
    *(0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602, 0x0203, 0x0201, 0x0202),
    *(0x0904, 0x0905, 0x0906, 0x0708),
)
_HANDSHAKE, _ALERT = 22, 21
_SUPPORTED_VERSIONS, _KEY_SHARE = 43, 51


def _u16(*numbers: int) -> bytes:
    return struct.pack(f">{len(numbers)}H", *numbers)


def _long(data: bytes) -> bytes:
    return _u16(len(data)) + data


def _short(data: bytes) -> bytes:
    return bytes([len(data)]) + data


def _extension(number: int, data: bytes) -> bytes:
    return _u16(number) + _long(data)


def client_hello(version: int, suites: Iterable[int], groups: Iterable[int]) -> bytes:
    """One record. For TLS 1.3 without a key share: the server then names a group it takes."""
    extensions = _extension(10, _long(_u16(*groups))) + _extension(11, _short(b"\x00"))
    extensions += _extension(13, _long(_u16(*SIGNATURES))) + _extension(23, b"")
    session, offered = b"", [*suites]
    if version == TLS13:
        extensions += _extension(_SUPPORTED_VERSIONS, _short(_u16(TLS13)))
        extensions += _extension(_KEY_SHARE, _long(b""))
        session = os.urandom(32)
    else:
        offered.append(0x00FF)  # secure renegotiation, RFC 5746
    body = _u16(min(version, 0x0303)) + os.urandom(32) + _short(session)
    body += _long(_u16(*offered)) + _short(b"\x00")
    if version != VERSIONS["ssl3"]:
        body += _long(extensions)
    message = b"\x01" + len(body).to_bytes(3) + body
    return bytes([_HANDSHAKE]) + _u16(min(version, 0x0301)) + _long(message)


@dataclass(frozen=True)
class Answer:
    """A ServerHello, or ``end``: what came instead."""

    version: int | None = None
    suite: int | None = None
    group: int | None = None
    end: str | None = None


def parse_server_hello(message: bytes) -> Answer:
    """The handshake message without its record. A HelloRetryRequest is one too."""
    version = int.from_bytes(message[4:6])
    at = 39 + message[38]  # after the session id
    suite = int.from_bytes(message[at : at + 2])
    group, rest = None, message[at + 5 :]  # after the suite, compression and length
    while rest:
        kind, size = struct.unpack(">HH", rest[:4])
        data, rest = rest[4 : 4 + size], rest[4 + size :]
        if kind == _SUPPORTED_VERSIONS:
            version = int.from_bytes(data)
        elif kind == _KEY_SHARE:
            group = int.from_bytes(data[:2])
    return Answer(version, suite, group)


def _read(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        more = sock.recv(size - len(data))
        if not more:
            raise EOFError
        data += more
    return data


def _postgres(sock: socket.socket) -> None:
    sock.sendall(struct.pack(">II", 8, 80877103))
    if _read(sock, 1) != b"S":
        raise ConnectionError("no TLS")


def _mysql(sock: socket.socket) -> None:
    _read(sock, int.from_bytes(_read(sock, 4)[:3], "little"))
    # protocol 4.1, TLS, secure connection, plugin names; 16 MB packets; utf8mb4
    asks = struct.pack("<IIB", 0x0200 | 0x0800 | 0x8000 | 0x80000, 1 << 24, 45) + bytes(23)
    sock.sendall(len(asks).to_bytes(3, "little") + b"\x01" + asks)


STARTTLS: dict[str, Callable[[socket.socket], None]] = {"postgres": _postgres, "mysql": _mysql}


def _first_answer(sock: socket.socket) -> Answer:
    message = b""
    while len(message) < 4 or len(message) < 4 + int.from_bytes(message[1:4]):
        kind, _, size = struct.unpack(">BHH", _read(sock, 5))
        data = _read(sock, size)
        if kind == _ALERT:
            return Answer(end=f"alert {data[1]}")
        if kind != _HANDSHAKE:
            return Answer(end=f"record type {kind}")
        message += data
    return parse_server_hello(message[: 4 + int.from_bytes(message[1:4])])


def ask(address: tuple[str, int], hello: bytes, starttls: str = "") -> Answer:
    try:
        with socket.create_connection(address, TIMEOUT_S) as sock:
            if starttls:
                STARTTLS[starttls](sock)
            sock.sendall(hello)
            return _first_answer(sock)
    except EOFError:
        return Answer(end="closed")
    except OSError as exc:
        return Answer(end=str(exc) or type(exc).__name__)


def suite_id(number: int) -> str:
    """As in pqlatte.tls_suites.Suite.id."""
    return f"0x{number >> 8:02X},0x{number & 0xFF:02X}"


def tls(host: str, port: int, starttls: str = "") -> tuple[dict[str, set[str]], dict[str, str]]:
    """Per peer profile of tls-inventory: what is accepted, and how the server says no."""
    accepted: dict[str, set[str]] = {}
    ends: dict[str, Counter[str]] = {}

    def probe(hello: bytes) -> Answer:
        return ask((host, port), hello, starttls)

    with ThreadPoolExecutor(WORKERS) as pool:
        for profile, version in VERSIONS.items():
            suites = SUITES_13 if version == TLS13 else SUITES
            groups = tuple(GROUPS.values()) if version == TLS13 else CURVES
            answers = [
                *pool.map(lambda s, v=version, g=groups: probe(client_hello(v, [s], g)), suites)
            ]
            accepted[profile] = {
                suite_id(s)
                for s, a in zip(suites, answers, strict=True)
                if (a.version, a.suite) == (version, s)
            }
            ends[profile] = Counter(a.end for a in answers if a.end)
        answers = [
            *pool.map(lambda g: probe(client_hello(TLS13, SUITES_13[:3], [g])), GROUPS.values())
        ]
    accepted["tls1.3-groups"] = {
        name
        for (name, g), a in zip(GROUPS.items(), answers, strict=True)
        if (a.version, a.group) == (TLS13, g)
    }
    ends["tls1.3-groups"] = Counter(a.end for a in answers if a.end)
    return accepted, {p: ", ".join(e) for p, e in ends.items()}


_SSH_LISTS = ("kex", "host-key", "cipher", "cipher", "mac", "mac")
_MARKERS = ("ext-info-", "kex-strict-", "kexguess2@")


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Per peer profile of ssh-inventory: what the server lists, both directions together."""
    if payload[:1] != b"\x14":
        raise ValueError("not a KEXINIT")
    lists: dict[str, dict[str, None]] = {}
    rest = payload[17:]  # after the type and the cookie
    for profile in _SSH_LISTS:
        size = int.from_bytes(rest[:4])
        names, rest = rest[4 : 4 + size].decode(), rest[4 + size :]
        real = [n for n in names.split(",") if n and not n.startswith(_MARKERS)]
        lists.setdefault(profile, {}).update(dict.fromkeys(real))
    return {profile: list(names) for profile, names in lists.items()}


def ssh(host: str, port: int) -> tuple[str, dict[str, list[str]]]:
    """The server's version line and its lists."""
    with socket.create_connection((host, port), TIMEOUT_S) as sock, sock.makefile("rb") as read:
        sock.sendall(b"SSH-2.0-inventory_truth\r\n")
        line = read.readline()
        while line and not line.startswith(b"SSH-"):
            line = read.readline()
        packet = read.read(int.from_bytes(read.read(4)))
    return line.decode(errors="replace").strip(), parse_kexinit(packet[1 : len(packet) - packet[0]])


def differences(checks: Iterable[Any], truth: dict[str, Any]) -> list[str]:
    """What the evidence of an inventory pack says and ``truth`` does not, or the reverse."""
    found = []
    for ev in checks:
        data, profile = ev["data"], ev["data"]["profile"]
        got = [s["id"] for s in data["suites"]] if "suites" in data else None
        got = got or data.get("groups") or data.get("listed") or []
        for what, names in (
            ("missing", set(truth[profile]) - set(got)),
            ("not accepted", set(got) - set(truth[profile])),
        ):
            if names:
                found.append(f"{profile}: {what} {' '.join(sorted(names))}")
        unsure = ev["kind"] == "error" or data.get("complete") is False
        if unsure:
            found.append(f"unsure: {ev['summary'][-90:]}")
    return found
