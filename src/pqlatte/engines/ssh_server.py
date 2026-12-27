"""A minimal SSH 2.0 server that answers one client with a chosen ciphertext.

The hybrid key exchanges of RFC 10042 put the ML-KEM ciphertext in the
server's reply, so it is the SSH *client* that decapsulates, exactly as a TLS
client does in :mod:`pqlatte.engines.tls13_server`. The shared secret goes
into the exchange hash the server signs, so a client that derives a different
secret computes a different hash and the signature cannot verify: it must
abort. A client that skips the re-encryption check derives the honest secret,
the signature verifies, and it goes on to send its first encrypted packet.

That packet is the evidence: the client encrypted it under keys derived from
the secret we chose, so only a client that agreed with us can produce it. No
host key has to be trusted for a *correct* client to abort, but an untrusted
host key makes it abort too, which is why every scan starts with a control
handshake that carries an untouched ciphertext.

Only what the question needs is implemented: one key exchange, one host key
algorithm (``ssh-ed25519``), one cipher (``aes256-gcm@openssh.com``), no
compression, no user authentication, and no rekeying. The server reads one
encrypted packet and never writes one.

Wire details follow RFC 10042 and OpenSSH's kexgen.c, which agree: the
exchange hash is over the identification strings, both KEXINIT payloads, the
host key blob, ``C_INIT``, ``S_REPLY`` and the string-encoded shared secret,
and that same encoding feeds the key derivation of RFC 4253 section 7.2.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mlkem, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CTR

from pqlatte import client_fo, fo
from pqlatte.client_fo import Reaction

IDENT = b"SSH-2.0-pqlatte"

# Message numbers (RFC 4253, and RFC 10042 for 30 and 31).
MSG_DISCONNECT = 1
MSG_IGNORE = 2
MSG_UNIMPLEMENTED = 3
MSG_DEBUG = 4
MSG_KEXINIT = 20
MSG_NEWKEYS = 21
MSG_KEX_HYBRID_INIT = 30
MSG_KEX_HYBRID_REPLY = 31

# Host key algorithms we can sign with, best first. Two are needed: wolfSSH
# builds commonly carry ECDSA but not Ed25519.
HOST_KEY_ALGORITHMS = ("ssh-ed25519", "ecdsa-sha2-nistp256")
# Two ciphers are needed: Dropbear ships without GCM, and GCM is all some
# embedded builds of others have.
CIPHERS = ("aes256-gcm@openssh.com", "aes256-ctr")
MAC = "hmac-sha2-256"  # unused with GCM, which authenticates by itself.

_KEY_BYTES = 32  # both ciphers are AES-256
_GCM_IV_BYTES = 12
_CTR_IV_BYTES = 16
_MAC_BYTES = 32  # hmac-sha2-256
_TAG_BYTES = 16
_BLOCK_BYTES = 16
_MAX_PACKET = 256 * 1024

# Curve of the traditional half, or None for X25519, by key exchange name.
_CURVES: dict[str, ec.EllipticCurve | None] = {
    "mlkem768x25519-sha256": None,
    "mlkem768nistp256-sha256": ec.SECP256R1(),
    "mlkem1024nistp384-sha384": ec.SECP384R1(),
}

_PUBLIC: dict[int, type[mlkem.MLKEM768PublicKey] | type[mlkem.MLKEM1024PublicKey]] = {
    768: mlkem.MLKEM768PublicKey,
    1024: mlkem.MLKEM1024PublicKey,
}

ALGORITHMS = tuple(_CURVES)

HostKey = ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey


class ProtocolError(Exception):
    """The peer did not speak SSH the way this server needs."""


def algorithms() -> tuple[str, ...]:
    return ALGORITHMS


def _hash(kex: str) -> str:
    return "sha384" if kex.endswith("-sha384") else "sha256"


def digest(kex: str, data: bytes) -> bytes:
    return hashlib.new(_hash(kex), data).digest()


def curve(kex: str) -> ec.EllipticCurve | None:
    """The curve of the traditional half, or None where it is X25519."""
    return _CURVES[kex]


def classical_bytes(kex: str) -> int:
    """Length of the traditional public key in ``C_INIT`` and ``S_REPLY``."""
    chosen = _CURVES[kex]
    if chosen is None:
        return 32
    return 1 + 2 * ((chosen.key_size + 7) // 8)


def ml_kem_offset(kex: str) -> int:
    """Where the ML-KEM ciphertext starts inside ``S_REPLY``: always first."""
    return 0


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _name_list(names: str) -> bytes:
    return _string(names.encode("ascii"))


def host_key(algorithm: str = HOST_KEY_ALGORITHMS[0]) -> HostKey:
    """A throwaway host key. Nothing here needs the client to trust it."""
    if algorithm == "ssh-ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if algorithm == "ecdsa-sha2-nistp256":
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError(f"{algorithm} is not a host key algorithm this server has")


class HostKeys:
    """One host key per algorithm, made when first asked and then kept.

    The key has to stay the same across a scan: a client that remembers the
    host key from the control connection would refuse a different one later,
    which would look exactly like the rejection we are testing for.
    """

    def __init__(self) -> None:
        self._keys: dict[str, HostKey] = {}

    def get(self, algorithm: str) -> HostKey:
        if algorithm not in self._keys:
            self._keys[algorithm] = host_key(algorithm)
        return self._keys[algorithm]


def _mpint(value: int) -> bytes:
    width = (value.bit_length() + 8) // 8 or 1
    return _string(value.to_bytes(width, "big"))


def host_key_blob(algorithm: str, key: HostKey) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return _string(b"ssh-ed25519") + _string(key.public_key().public_bytes_raw())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return _string(algorithm.encode()) + _string(b"nistp256") + _string(point)


def _signature_blob(algorithm: str, key: HostKey, exchange_hash: bytes) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return _string(b"ssh-ed25519") + _string(key.sign(exchange_hash))
    # RFC 5656: the signature is two mpints, over H hashed with the curve's hash.
    r, sig_s = decode_dss_signature(key.sign(exchange_hash, ec.ECDSA(hashes.SHA256())))
    return _string(algorithm.encode()) + _string(_mpint(r) + _mpint(sig_s))


def host_key_algorithm(offered: tuple[str, ...]) -> str | None:
    """The client's first choice that we can sign with.

    RFC 4253 section 7.1 gives the order to the client, and clients check it:
    Go's x/crypto/ssh refuses a signature whose algorithm is not the one its
    own list chose, even when it would accept that algorithm elsewhere.
    """
    return next((x for x in offered if x in HOST_KEY_ALGORITHMS), None)


def cipher_algorithm(offered: tuple[str, ...]) -> str | None:
    """The client's first cipher that we can read, by the same rule."""
    return next((x for x in offered if x in CIPHERS), None)


def kexinit_payload(kex: str) -> bytes:
    """Our KEXINIT, offering exactly what this server can do."""
    ciphers = ",".join(CIPHERS)
    lists = [
        kex,
        ",".join(HOST_KEY_ALGORITHMS),
        ciphers,
        ciphers,
        MAC,
        MAC,
        "none",
        "none",
        "",
        "",
    ]
    body = bytes([MSG_KEXINIT]) + os.urandom(16)
    for names in lists:
        body += _name_list(names)
    return body + b"\x00" + struct.pack(">I", 0)


@dataclass(frozen=True)
class ClientKex:
    """What the client said it can do."""

    payload: bytes
    kex: tuple[str, ...]
    host_key: tuple[str, ...]
    cipher_s2c: tuple[str, ...]
    cipher_c2s: tuple[str, ...]
    mac_c2s: tuple[str, ...]
    guess_follows: bool


def parse_kexinit(payload: bytes) -> ClientKex:
    if not payload or payload[0] != MSG_KEXINIT:
        raise ProtocolError("the client's first packet was not a KEXINIT")
    at = 17  # message number and the 16-byte cookie
    names: list[tuple[str, ...]] = []
    for _ in range(10):
        if at + 4 > len(payload):
            raise ProtocolError("the KEXINIT ended inside its name-lists")
        (length,) = struct.unpack_from(">I", payload, at)
        at += 4
        if at + length > len(payload):
            raise ProtocolError("a KEXINIT name-list ran past the packet")
        text = payload[at : at + length].decode("ascii", "replace")
        at += length
        names.append(tuple(x for x in text.split(",") if x))
    if at >= len(payload):
        raise ProtocolError("the KEXINIT carried no first_kex_packet_follows")
    return ClientKex(
        payload=payload,
        kex=names[0],
        host_key=names[1],
        cipher_c2s=names[2],
        cipher_s2c=names[3],
        mac_c2s=names[4],
        guess_follows=payload[at] != 0,
    )


@dataclass(frozen=True)
class Exchange:
    """The server's side of one hybrid key exchange."""

    reply: bytes
    secret: bytes  # already string-encoded, as the hash and the KDF want it


def respond(kex: str, client_init: bytes, probe: tuple[int, int] | None) -> Exchange:
    """Encapsulate to ``C_INIT``, optionally flipping one ciphertext bit.

    ``probe`` is a position inside the ML-KEM ciphertext and a mask, as
    :func:`pqlatte.client_fo.coefficient_probe` gives them. The shared secret
    is the honest one either way: that is the whole point, since a client that
    checks the re-encryption derives ``J(z || c')`` instead and cannot agree.
    """
    level = client_fo.level_of(kex)
    classical_len = classical_bytes(kex)
    expected = fo.ek_bytes(level) + classical_len
    if len(client_init) != expected:
        raise ProtocolError(
            f"{kex}: the client's C_INIT is {len(client_init)} bytes, expected {expected}"
        )
    peer_ek, peer_classical = client_init[:-classical_len], client_init[-classical_len:]

    ek = _PUBLIC[level].from_public_bytes(peer_ek)
    kem_secret, ciphertext = ek.encapsulate()
    if probe is not None:
        position, mask = probe
        ciphertext = fo.flip(ciphertext, position, mask)

    chosen = _CURVES[kex]
    if chosen is None:
        ours = x25519.X25519PrivateKey.generate()
        classical_secret = ours.exchange(x25519.X25519PublicKey.from_public_bytes(peer_classical))
        classical_share = ours.public_key().public_bytes_raw()
    else:
        key = ec.generate_private_key(chosen)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(chosen, peer_classical)
        classical_secret = key.exchange(ec.ECDH(), peer)
        classical_share = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    secret = digest(kex, kem_secret + classical_secret)
    return Exchange(reply=ciphertext + classical_share, secret=_string(secret))


@dataclass(frozen=True)
class Transcript:
    """Everything both sides have seen, in the order the exchange hash wants."""

    client_ident: bytes
    server_ident: bytes
    client_kexinit: bytes
    server_kexinit: bytes
    key_blob: bytes
    client_init: bytes
    reply: bytes
    secret: bytes  # already string-encoded


def exchange_hash(kex: str, seen: Transcript) -> bytes:
    """H, over everything both sides have seen, with the secret last."""
    body = (
        _string(seen.client_ident)
        + _string(seen.server_ident)
        + _string(seen.client_kexinit)
        + _string(seen.server_kexinit)
        + _string(seen.key_blob)
        + _string(seen.client_init)
        + _string(seen.reply)
        + seen.secret
    )
    return digest(kex, body)


def derive(kex: str, secret: bytes, exchange: bytes, letter: bytes, need: int) -> bytes:
    """RFC 4253 section 7.2, with the first exchange hash as the session id."""
    out = digest(kex, secret + exchange + letter + exchange)
    while len(out) < need:
        out += digest(kex, secret + exchange + out)
    return out[:need]


def _unpad(plain: bytes) -> bytes:
    """Drop the padding length and the padding, leaving the payload."""
    padding = plain[0]
    if not 4 <= padding < len(plain):
        raise ProtocolError("the packet's padding length is out of range")
    return plain[1 : len(plain) - padding]


def _announced(size: int) -> int:
    if not _BLOCK_BYTES <= size <= _MAX_PACKET:
        raise ProtocolError(f"the client announced a {size}-byte encrypted packet")
    return size


class _GcmOpener:
    """Reads aes256-gcm@openssh.com packets, where the length is the AAD."""

    def __init__(self, key: bytes, iv: bytes, mac_key: bytes, sequence: int) -> None:
        del mac_key, sequence  # GCM authenticates by itself
        self._aead = AESGCM(key)
        self._fixed, self._counter = iv[:4], int.from_bytes(iv[4:], "big")

    def open(self, length: bytes, body: bytes) -> bytes:
        nonce = self._fixed + self._counter.to_bytes(8, "big")
        self._counter = (self._counter + 1) % (1 << 64)
        return _unpad(self._aead.decrypt(nonce, body, length))

    def read(self, sock: socket.socket) -> bytes:
        length = _recv_exact(sock, 4)
        size = _announced(struct.unpack(">I", length)[0])
        return self.open(length, _recv_exact(sock, size + _TAG_BYTES))


class _CtrOpener:
    """Reads aes256-ctr packets, where the length is encrypted and MACed."""

    def __init__(self, key: bytes, iv: bytes, mac_key: bytes, sequence: int) -> None:
        self._stream = Cipher(AES(key), CTR(iv)).decryptor()
        self._mac_key = mac_key
        self._sequence = sequence

    def read(self, sock: socket.socket) -> bytes:
        head = self._stream.update(_recv_exact(sock, _BLOCK_BYTES))
        size = _announced(struct.unpack(">I", head[:4])[0])
        plain = head + self._stream.update(_recv_exact(sock, size + 4 - _BLOCK_BYTES))
        mac = crypto_hmac.HMAC(self._mac_key, hashes.SHA256())
        mac.update(struct.pack(">I", self._sequence) + plain)
        mac.verify(_recv_exact(sock, _MAC_BYTES))
        self._sequence = (self._sequence + 1) % (1 << 32)
        return _unpad(plain[4:])


_OPENERS: dict[str, type[_GcmOpener] | type[_CtrOpener]] = {
    "aes256-gcm@openssh.com": _GcmOpener,
    "aes256-ctr": _CtrOpener,
}
_IV_BYTES = {"aes256-gcm@openssh.com": _GCM_IV_BYTES, "aes256-ctr": _CTR_IV_BYTES}

Opener = _GcmOpener | _CtrOpener


def opener(kex: str, cipher: str, secret: bytes, exchange: bytes, sequence: int) -> Opener:
    """The reader for what the client sends, keyed as RFC 4253 section 7.2 says."""
    return _OPENERS[cipher](
        derive(kex, secret, exchange, b"C", _KEY_BYTES),
        derive(kex, secret, exchange, b"A", _IV_BYTES[cipher]),
        derive(kex, secret, exchange, b"E", _MAC_BYTES),
        sequence,
    )


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    out = b""
    while len(out) < count:
        chunk = sock.recv(count - len(out))
        if not chunk:
            raise ProtocolError("the client closed the connection")
        out += chunk
    return out


def read_ident(sock: socket.socket) -> bytes:
    """The client's identification string, without its line ending."""
    line = b""
    while True:
        byte = sock.recv(1)
        if not byte:
            raise ProtocolError("the client closed the connection before identifying itself")
        if byte == b"\n":
            line = line.removesuffix(b"\r")
            if line.startswith(b"SSH-"):
                return line
            line = b""
            continue
        line += byte
        if len(line) > 255:
            raise ProtocolError("the client's identification string ran past 255 bytes")


def pack(payload: bytes) -> bytes:
    """One unencrypted binary packet, padded as RFC 4253 asks."""
    padding = _BLOCK_BYTES - ((len(payload) + 5) % _BLOCK_BYTES)
    if padding < 4:
        padding += _BLOCK_BYTES
    body = bytes([padding]) + payload + os.urandom(padding)
    return struct.pack(">I", len(body)) + body


def read_packet(sock: socket.socket) -> bytes:
    """The payload of one unencrypted binary packet."""
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if not 8 <= length <= _MAX_PACKET:
        raise ProtocolError(f"the client announced a {length}-byte packet")
    body = _recv_exact(sock, length)
    padding = body[0]
    if not 4 <= padding < length:
        raise ProtocolError("the packet's padding length is out of range")
    return body[1 : length - padding]


@dataclass(frozen=True)
class Outcome:
    reaction: Reaction
    detail: str


def _unusable(offer: ClientKex, kex: str) -> Outcome | None:
    """Reasons this client cannot answer the question at all."""
    if kex not in offer.kex:
        return Outcome(Reaction.NO_PQ_SHARE, f"the client did not offer {kex}")
    if host_key_algorithm(offer.host_key) is None:
        return Outcome(
            Reaction.UNCLEAR,
            f"the client accepts none of {', '.join(HOST_KEY_ALGORITHMS)}",
        )
    if cipher_algorithm(offer.cipher_c2s) is None:
        return Outcome(Reaction.UNCLEAR, f"the client accepts none of {', '.join(CIPHERS)}")
    if MAC not in offer.mac_c2s and cipher_algorithm(offer.cipher_c2s) != "aes256-gcm@openssh.com":
        return Outcome(Reaction.UNCLEAR, f"the client does not accept {MAC}")
    return None


def _describe(payload: bytes) -> str:
    kind = payload[0] if payload else 0
    if kind == MSG_DISCONNECT:
        return "the client decrypted under our key and then disconnected"
    return f"the client sent packet type {kind} encrypted under our key"


def _counted(sock: socket.socket, seen: list[int]) -> bytes:
    """One plaintext packet, counted towards the client's sequence number."""
    payload = read_packet(sock)
    seen[0] += 1
    return payload


def _stopped(exc: Exception) -> Outcome:
    """What an exception while reading says about the client."""
    if isinstance(exc, TimeoutError):
        return Outcome(Reaction.UNCLEAR, "the client said nothing in time")
    if isinstance(exc, ProtocolError):
        return Outcome(Reaction.ABORTED, f"the client stopped: {exc}")
    # A reset is how several clients drop a key exchange they refused.
    return Outcome(Reaction.ABORTED, f"the client dropped the connection: {exc}")


def _until_newkeys(sock: socket.socket, seen: list[int]) -> Outcome | None:
    """Read plaintext packets up to NEWKEYS; an outcome means it never came.

    ``seen`` ends up holding how many packets the client sent, which is the
    sequence number its first encrypted packet carries.
    """
    while True:
        try:
            payload = read_packet(sock)
        except (ProtocolError, OSError) as exc:
            return _stopped(exc)
        seen[0] += 1
        kind = payload[0] if payload else 0
        if kind in (MSG_IGNORE, MSG_DEBUG, MSG_UNIMPLEMENTED):
            continue
        if kind == MSG_NEWKEYS:
            return None
        if kind == MSG_DISCONNECT:
            return Outcome(Reaction.ABORTED, "the client sent a plaintext disconnect")
        return Outcome(Reaction.UNCLEAR, f"the client sent packet type {kind} before NEWKEYS")


def _read_reaction(sock: socket.socket, keyed: Callable[[int], Opener], seen: list[int]) -> Outcome:
    """What the client made of our reply: only our own keys can open its packet."""
    stopped = _until_newkeys(sock, seen)
    if stopped is not None:
        return stopped
    try:
        payload = keyed(seen[0]).read(sock)
    except (ProtocolError, OSError) as exc:
        return _stopped(exc)
    except Exception:  # noqa: BLE001 - any AEAD failure means a different secret
        return Outcome(Reaction.ABORTED, "the client's packet does not decrypt under our key")
    return Outcome(Reaction.FINISHED, _describe(payload))


def handshake(
    sock: socket.socket,
    kex: str,
    probe: tuple[int, int] | None,
    keys: HostKeys | None = None,
) -> Outcome:
    """Answer one client, with ``probe`` applied to the ML-KEM ciphertext."""
    if kex not in _CURVES:
        raise ValueError(f"{kex} is not a hybrid ML-KEM key exchange")
    sock.sendall(IDENT + b"\r\n")
    client_ident = read_ident(sock)

    # Every packet the client sends counts towards the sequence number its
    # first encrypted packet carries, and the MAC covers that number.
    seen = [0]
    server_kexinit = kexinit_payload(kex)
    sock.sendall(pack(server_kexinit))
    offer = parse_kexinit(_counted(sock, seen))
    refused = _unusable(offer, kex)
    if refused is not None:
        return refused
    if offer.guess_follows and offer.kex[0] != kex:
        _counted(sock, seen)  # a wrong guess: RFC 4253 says to drop that packet

    payload = _counted(sock, seen)
    if not payload or payload[0] != MSG_KEX_HYBRID_INIT:
        kind = payload[0] if payload else 0
        return Outcome(Reaction.UNCLEAR, f"the client sent packet type {kind}, not a KEX init")
    (length,) = struct.unpack_from(">I", payload, 1)
    client_init = payload[5 : 5 + length]

    algorithm = host_key_algorithm(offer.host_key)
    assert algorithm is not None  # noqa: S101 - _unusable already rejected an empty list
    signing = (keys if keys is not None else HostKeys()).get(algorithm)
    blob = host_key_blob(algorithm, signing)
    exchange = respond(kex, client_init, probe)
    hashed = exchange_hash(
        kex,
        Transcript(
            client_ident=client_ident,
            server_ident=IDENT,
            client_kexinit=offer.payload,
            server_kexinit=server_kexinit,
            key_blob=blob,
            client_init=client_init,
            reply=exchange.reply,
            secret=exchange.secret,
        ),
    )
    reply = (
        bytes([MSG_KEX_HYBRID_REPLY])
        + _string(blob)
        + _string(exchange.reply)
        + _string(_signature_blob(algorithm, signing, hashed))
    )
    sock.sendall(pack(reply) + pack(bytes([MSG_NEWKEYS])))

    cipher = cipher_algorithm(offer.cipher_c2s)
    assert cipher is not None  # noqa: S101 - _unusable already rejected an empty list
    return _read_reaction(sock, partial(opener, kex, cipher, exchange.secret, hashed), seen)
