"""A TLS 1.3 server that hands a connecting client a chosen ML-KEM ciphertext.

The packs elsewhere in PQLatte connect out; this one listens, because only
the peer that decapsulates can be asked whether it checks the
re-encryption. In TLS 1.3 that peer is the client.

The handshake is carried only as far as the question needs: ClientHello in,
ServerHello out with a key share of our choosing, then the server flight
encrypted under the handshake keys. What the client does next answers the
question without any certificate having to be trusted:

* the client's next record decrypts under the handshake key we derived, so
  it reached the same secret we did. With a probe in the ciphertext that
  means the re-encryption check did not reject it. The record is usually an
  alert about our throwaway certificate, which is just as good an answer as
  a Finished;
* the record does not decrypt, or the client closes, so it derived
  ``J(z || c')`` as FIPS 203 requires;
* the client keeps the connection open and says nothing until the timeout: no
  answer, so the probe is unclear.

Only one handshake happens per connection, and nothing is ever retried: a
probe that leaves the state unclear is reported as unclear rather than
guessed.

Group order on the wire follows draft-kwiatkowski-tls-ecdhe-mlkem: for
X25519MLKEM768 the ML-KEM part comes first in both the key share and the
shared secret, and for the NIST hybrids the elliptic-curve part does. The
control handshake proves the order: if it were wrong, no client would
decrypt our flight at all.
"""

import hashlib
import hmac
import os
import socket
import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

from pqlatte import client_fo, fo
from pqlatte.client_fo import Reaction

# Handshake and record constants (RFC 8446).
_RECORD_HANDSHAKE = 22
_RECORD_APPLICATION = 23
_RECORD_CHANGE_CIPHER_SPEC = 20
_RECORD_ALERT = 21
_CLIENT_HELLO = 1
_SERVER_HELLO = 2
_ENCRYPTED_EXTENSIONS = 8
_CERTIFICATE = 11
_CERTIFICATE_VERIFY = 15
_FINISHED = 20
_LEGACY_VERSION = b"\x03\x03"
_TLS13 = b"\x03\x04"
# TLS_AES_128_GCM_SHA256: the one suite every TLS 1.3 stack must implement.
_SUITE = b"\x13\x01"
_HASH_LEN = 32
_KEY_LEN = 16
_IV_LEN = 12
_EXT_SERVER_NAME = 0
_EXT_SUPPORTED_GROUPS = 10
_EXT_SIGNATURE_ALGORITHMS = 13
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51
# ecdsa_secp256r1_sha256: the certificate we sign with is never verified, but
# the algorithm still has to be one the client offered.
_SIG_ECDSA_P256 = b"\x04\x03"

# IANA TLS Supported Groups, and where the ML-KEM part sits in a share.
# https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
_CODE_POINTS: dict[str, int] = {
    "SecP256r1MLKEM768": 0x11EB,
    "X25519MLKEM768": 0x11EC,
    "SecP384r1MLKEM1024": 0x11ED,
}
# True when the ML-KEM part comes first in the key share and the secret.
_ML_KEM_FIRST: dict[str, bool] = {
    "SecP256r1MLKEM768": False,
    "X25519MLKEM768": True,
    "SecP384r1MLKEM1024": False,
}
_CURVES: dict[str, ec.EllipticCurve | None] = {
    "SecP256r1MLKEM768": ec.SECP256R1(),
    "X25519MLKEM768": None,  # X25519, not a NIST curve
    "SecP384r1MLKEM1024": ec.SECP384R1(),
}
_CLASSICAL_BYTES: dict[str, int] = {
    "SecP256r1MLKEM768": 65,
    "X25519MLKEM768": 32,
    "SecP384r1MLKEM1024": 97,
}
_PUBLIC: dict[int, type[mlkem.MLKEM768PublicKey] | type[mlkem.MLKEM1024PublicKey]] = {
    768: mlkem.MLKEM768PublicKey,
    1024: mlkem.MLKEM1024PublicKey,
}

GROUPS = tuple(_CODE_POINTS)


class ProtocolError(Exception):
    """The peer did not speak TLS 1.3 the way this server needs."""


def groups() -> tuple[str, ...]:
    return GROUPS


def code_point(group: str) -> int:
    try:
        return _CODE_POINTS[group]
    except KeyError:
        raise ValueError(f"group {group} is not a hybrid ML-KEM group") from None


def ml_kem_offset(group: str) -> int:
    """Where the ML-KEM ciphertext starts inside the server's key share."""
    return 0 if _ML_KEM_FIRST[group] else _CLASSICAL_BYTES[group]


def _u8(value: bytes) -> bytes:
    return bytes([len(value)]) + value


def _u16(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def _u24(value: bytes) -> bytes:
    return len(value).to_bytes(3, "big") + value


def _handshake(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + _u24(body)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    info = struct.pack(">H", length) + _u8(b"tls13 " + label) + _u8(context)
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _derive_secret(secret: bytes, label: bytes, transcript: bytes) -> bytes:
    return _hkdf_expand_label(secret, label, hashlib.sha256(transcript).digest(), _HASH_LEN)


@dataclass(frozen=True)
class Hello:
    """What the ClientHello told us."""

    session_id: bytes
    transcript: bytes
    key_shares: dict[int, bytes]
    groups: tuple[int, ...]
    signature_algorithms: tuple[bytes, ...]
    server_name: str | None
    tls13: bool

    def share_for(self, group: str) -> bytes | None:
        return self.key_shares.get(code_point(group))


def _parse_extensions(blob: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(blob):
        kind, size = struct.unpack_from(">HH", blob, pos)
        pos += 4
        if pos + size > len(blob):
            raise ProtocolError("extension runs past the end of the ClientHello")
        found[kind] = blob[pos : pos + size]
        pos += size
    return found


def parse_client_hello(record: bytes) -> Hello:
    """Read a ClientHello handshake message (without the record header)."""
    if not record or record[0] != _CLIENT_HELLO:
        raise ProtocolError("the first handshake message was not a ClientHello")
    size = int.from_bytes(record[1:4], "big")
    body = record[4 : 4 + size]
    if len(body) != size:
        raise ProtocolError("the ClientHello is shorter than its length says")
    pos = 2 + 32  # legacy_version, random
    session_len = body[pos]
    pos += 1
    session_id = body[pos : pos + session_len]
    pos += session_len
    suites_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2 + suites_len
    pos += 1 + body[pos]  # legacy_compression_methods
    extensions_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2
    extensions = _parse_extensions(body[pos : pos + extensions_len])

    versions = extensions.get(_EXT_SUPPORTED_VERSIONS, b"")
    offered = {versions[i : i + 2] for i in range(1, len(versions), 2)}

    shares: dict[int, bytes] = {}
    blob = extensions.get(_EXT_KEY_SHARE, b"")
    if len(blob) >= 2:
        inner = blob[2 : 2 + struct.unpack_from(">H", blob, 0)[0]]
        at = 0
        while at + 4 <= len(inner):
            group, length = struct.unpack_from(">HH", inner, at)
            at += 4
            shares[group] = inner[at : at + length]
            at += length

    named = extensions.get(_EXT_SUPPORTED_GROUPS, b"")[2:]
    group_list = tuple(struct.unpack_from(">H", named, i)[0] for i in range(0, len(named) - 1, 2))
    sig = extensions.get(_EXT_SIGNATURE_ALGORITHMS, b"")
    algorithms = tuple(sig[i : i + 2] for i in range(2, len(sig), 2))

    name = None
    sni = extensions.get(_EXT_SERVER_NAME, b"")
    if len(sni) > 5:
        name = sni[5 : 5 + struct.unpack_from(">H", sni, 3)[0]].decode("ascii", "replace")

    return Hello(
        session_id=session_id,
        transcript=record[: 4 + size],
        key_shares=shares,
        groups=group_list,
        signature_algorithms=algorithms,
        server_name=name,
        tls13=_TLS13 in offered,
    )


# A DER certificate and the key that signs with it.
Certificate = tuple[bytes, "ec.EllipticCurvePrivateKey"]


@dataclass(frozen=True)
class Exchange:
    """The server's side of one hybrid key exchange."""

    share: bytes
    secret: bytes


def respond(group: str, client_share: bytes, probe: tuple[int, int] | None) -> Exchange:
    """Encapsulate to the client's share, optionally flipping one ciphertext bit.

    ``probe`` is a position inside the ML-KEM ciphertext and a mask, as
    :func:`pqlatte.client_fo.coefficient_probe` gives them.
    """
    level = client_fo.level_of(group)
    classical_len = _CLASSICAL_BYTES[group]
    expected = fo.ek_bytes(level) + classical_len
    if len(client_share) != expected:
        raise ProtocolError(
            f"{group}: the client's key share is {len(client_share)} bytes, expected {expected}"
        )
    if _ML_KEM_FIRST[group]:
        peer_ek, peer_classical = client_share[:-classical_len], client_share[-classical_len:]
    else:
        peer_classical, peer_ek = client_share[:classical_len], client_share[classical_len:]

    ek = _PUBLIC[level].from_public_bytes(peer_ek)
    kem_secret, ciphertext = ek.encapsulate()
    if probe is not None:
        position, mask = probe
        ciphertext = fo.flip(ciphertext, position, mask)

    curve = _CURVES[group]
    if curve is None:
        ours = x25519.X25519PrivateKey.generate()
        classical_secret = ours.exchange(x25519.X25519PublicKey.from_public_bytes(peer_classical))
        classical_share = ours.public_key().public_bytes_raw()
    else:
        key = ec.generate_private_key(curve)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, peer_classical)
        classical_secret = key.exchange(ec.ECDH(), peer)
        classical_share = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    if _ML_KEM_FIRST[group]:
        return Exchange(ciphertext + classical_share, kem_secret + classical_secret)
    return Exchange(classical_share + ciphertext, classical_secret + kem_secret)


class _Sealer:
    """AEAD record protection for one direction."""

    def __init__(self, secret: bytes) -> None:
        self._aead = AESGCM(_hkdf_expand_label(secret, b"key", b"", _KEY_LEN))
        self._iv = _hkdf_expand_label(secret, b"iv", b"", _IV_LEN)
        self._seq = 0

    def _nonce(self) -> bytes:
        pad = self._seq.to_bytes(_IV_LEN, "big")
        self._seq += 1
        return bytes(a ^ b for a, b in zip(self._iv, pad, strict=True))

    def seal(self, content: bytes, kind: int) -> bytes:
        inner = content + bytes([kind])
        header = bytes([_RECORD_APPLICATION]) + _LEGACY_VERSION
        header += struct.pack(">H", len(inner) + 16)
        return header + self._aead.encrypt(self._nonce(), inner, header)

    def open(self, header: bytes, body: bytes) -> bytes:
        return self._aead.decrypt(self._nonce(), body, header)


def self_signed() -> Certificate:
    """A throwaway certificate. The client never has to accept it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqlatte probe")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER), key


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    out = b""
    while len(out) < count:
        chunk = sock.recv(count - len(out))
        if not chunk:
            raise ProtocolError("the client closed the connection")
        out += chunk
    return out


def _read_record(sock: socket.socket) -> tuple[int, bytes, bytes]:
    header = _recv_exact(sock, 5)
    length = struct.unpack_from(">H", header, 3)[0]
    return header[0], header, _recv_exact(sock, length)


@dataclass(frozen=True)
class Outcome:
    reaction: Reaction
    detail: str


def _server_flight(
    hello: Hello,
    group: str,
    exchange: Exchange,
    certificate: bytes,
    key: ec.EllipticCurvePrivateKey,
) -> tuple[bytes, _Sealer, bytes]:
    """Build everything after the ClientHello, and the keys to read the answer with."""
    extensions = _u16(
        struct.pack(">HH", _EXT_SUPPORTED_VERSIONS, 2)
        + _TLS13
        + struct.pack(">HH", _EXT_KEY_SHARE, len(exchange.share) + 4)
        + struct.pack(">H", code_point(group))
        + _u16(exchange.share)
    )
    server_hello = _handshake(
        _SERVER_HELLO,
        _LEGACY_VERSION + os.urandom(32) + _u8(hello.session_id) + _SUITE + b"\x00" + extensions,
    )
    transcript = hello.transcript + server_hello

    early = _hkdf_extract(bytes(_HASH_LEN), bytes(_HASH_LEN))
    handshake_secret = _hkdf_extract(_derive_secret(early, b"derived", b""), exchange.secret)
    client_secret = _derive_secret(handshake_secret, b"c hs traffic", transcript)
    server_secret = _derive_secret(handshake_secret, b"s hs traffic", transcript)
    sealer = _Sealer(server_secret)

    flight = _handshake(_ENCRYPTED_EXTENSIONS, _u16(b""))
    flight += _handshake(_CERTIFICATE, _u8(b"") + _u24(_u24(certificate) + _u16(b"")))
    transcript += flight
    to_sign = (
        b" " * 64
        + b"TLS 1.3, server CertificateVerify"
        + b"\x00"
        + hashlib.sha256(transcript).digest()
    )
    signature = key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
    verify = _handshake(_CERTIFICATE_VERIFY, _SIG_ECDSA_P256 + _u16(signature))
    flight += verify
    transcript += verify

    finished_key = _hkdf_expand_label(server_secret, b"finished", b"", _HASH_LEN)
    verify_data = hmac.new(
        finished_key, hashlib.sha256(transcript).digest(), hashlib.sha256
    ).digest()
    flight += _handshake(_FINISHED, verify_data)

    records = bytes([_RECORD_HANDSHAKE]) + _LEGACY_VERSION + _u16(server_hello)
    records += bytes([_RECORD_CHANGE_CIPHER_SPEC]) + _LEGACY_VERSION + _u16(b"\x01")
    records += sealer.seal(flight, _RECORD_HANDSHAKE)
    return records, _Sealer(client_secret), transcript


def _unusable(hello: Hello, group: str) -> Outcome | None:
    """Reasons this client cannot answer the question at all."""
    if not hello.tls13:
        return Outcome(Reaction.UNCLEAR, "the client did not offer TLS 1.3")
    if hello.share_for(group) is None:
        return Outcome(Reaction.NO_PQ_SHARE, f"the ClientHello carried no {group} key share")
    if _SIG_ECDSA_P256 not in hello.signature_algorithms:
        return Outcome(Reaction.UNCLEAR, "the client does not accept ecdsa_secp256r1_sha256")
    return None


def _read_reaction(sock: socket.socket, opener: _Sealer) -> Outcome:
    """What the client made of our flight."""
    while True:
        try:
            kind, header, body = _read_record(sock)
        except TimeoutError:
            # Still connected and silent: that is no answer, and so no rejection.
            return Outcome(Reaction.UNCLEAR, "the client said nothing in time")
        except (ProtocolError, OSError) as exc:
            return Outcome(Reaction.ABORTED, f"the client stopped: {exc}")
        if kind == _RECORD_CHANGE_CIPHER_SPEC:
            continue
        if kind == _RECORD_ALERT:
            return Outcome(Reaction.ABORTED, "the client sent a plaintext alert")
        if kind != _RECORD_APPLICATION:
            return Outcome(Reaction.UNCLEAR, f"the client sent record type {kind}")
        try:
            inner = opener.open(header, body)
        except Exception:  # noqa: BLE001 - any AEAD failure means a different secret
            return Outcome(Reaction.ABORTED, "the client's record does not decrypt under our key")
        return Outcome(Reaction.FINISHED, _describe(inner))


def handshake(
    sock: socket.socket,
    group: str,
    probe: tuple[int, int] | None,
    certificate: Certificate | None = None,
) -> Outcome:
    """Answer one client, with ``probe`` applied to the ML-KEM ciphertext."""
    kind, _, body = _read_record(sock)
    if kind != _RECORD_HANDSHAKE:
        return Outcome(Reaction.UNCLEAR, f"first record was type {kind}, not a handshake")
    hello = parse_client_hello(body)
    refused = _unusable(hello, group)
    if refused is not None:
        return refused

    share = hello.share_for(group)
    assert share is not None  # noqa: S101 - _unusable already rejected a missing share
    cert, key = certificate if certificate is not None else self_signed()
    exchange = respond(group, share, probe)
    records, opener, _ = _server_flight(hello, group, exchange, cert, key)
    sock.sendall(records)
    return _read_reaction(sock, opener)


def _describe(inner: bytes) -> str:
    """Say what the client sent once we know it shares our secret."""
    while inner and inner[-1] == 0:
        inner = inner[:-1]
    if not inner:
        return "the client sent an empty record under our key"
    kind, content = inner[-1], inner[:-1]
    if kind == _RECORD_ALERT and len(content) >= 2:
        return f"the client decrypted our flight and sent alert {content[1]}"
    if kind == _RECORD_HANDSHAKE and content[:1] == bytes([_FINISHED]):
        return "the client decrypted our flight and finished the handshake"
    return f"the client decrypted our flight and sent record type {kind}"
