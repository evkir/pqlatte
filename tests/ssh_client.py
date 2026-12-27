"""A test SSH client, correct or broken, for the server in ``ssh_server``.

Only enough of RFC 4253 and RFC 10042 to run one key exchange and send one
encrypted packet. The ML-KEM half uses kyber-py, so the broken client can do
what a broken implementation does: decrypt the message without re-encrypting
and keep the honest shared secret.
"""

import hashlib
import socket
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CTR
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

from pqlatte import client_fo
from pqlatte.engines import ssh_server as server

SETS = {768: ML_KEM_768, 1024: ML_KEM_1024}

Private = x25519.X25519PrivateKey | ec.EllipticCurvePrivateKey


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _take(blob: bytes, at: int) -> tuple[bytes, int]:
    (length,) = struct.unpack_from(">I", blob, at)
    return blob[at + 4 : at + 4 + length], at + 4 + length


def kexinit(
    kex: str,
    host_keys: str = "ssh-ed25519,ecdsa-sha2-nistp256",
    cipher: str = server.CIPHERS[0],
) -> bytes:
    lists = [kex, host_keys, cipher, cipher, "hmac-sha2-256", "hmac-sha2-256"]
    body = bytes([server.MSG_KEXINIT]) + b"\x00" * 16
    for names in [*lists, "none", "none", "", ""]:
        body += _string(names.encode())
    return body + b"\x00" + struct.pack(">I", 0)


def honest_secret(kem: object, dk: bytes, ciphertext: bytes) -> bytes:
    """What a client that skips the re-encryption check derives: K = G(m || h)."""
    dk_pke = dk[: 384 * kem.k]  # type: ignore[attr-defined]
    message = kem._k_pke_decrypt(dk_pke, ciphertext)  # type: ignore[attr-defined]
    return hashlib.sha3_512(message + dk[-64:-32]).digest()[:32]


class Client:
    """One run of the key exchange, as a correct or a broken client."""

    def __init__(
        self,
        kex: str,
        *,
        broken: bool = False,
        host_keys: str | None = None,
        cipher: str = server.CIPHERS[0],
    ) -> None:
        self.kex = kex
        self.broken = broken
        self.cipher = cipher
        self.host_keys = host_keys if host_keys is not None else "ssh-ed25519"
        self.kem = SETS[client_fo.level_of(kex)]
        self.failure: str | None = None

    def _classical(self) -> tuple[bytes, Private]:
        chosen = server.curve(self.kex)
        if chosen is None:
            montgomery = x25519.X25519PrivateKey.generate()
            return montgomery.public_key().public_bytes_raw(), montgomery
        key = ec.generate_private_key(chosen)
        return (
            key.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            ),
            key,
        )

    def _shared(self, key: Private, peer: bytes) -> bytes:
        if isinstance(key, x25519.X25519PrivateKey):
            return key.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        chosen = server.curve(self.kex)
        assert chosen is not None
        return key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(chosen, peer))

    def _chosen(self) -> str:
        """The host key algorithm our own list picks, as RFC 4253 section 7.1 says."""
        return self.host_keys.split(",")[0]

    def _verify(self, blob: bytes, signature: bytes, exchange: bytes) -> bool:
        name, at = _take(blob, 0)
        # Go's x/crypto/ssh refuses a signature under another algorithm; so do we.
        if name.decode() != self._chosen() or _take(signature, 0)[0] != name:
            self.failure = "wrong signature algorithm"
            return False
        if name == b"ssh-ed25519":
            raw, _ = _take(blob, at)
            inner, _ = _take(signature, len(name) + 4)
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(inner, exchange)
            except InvalidSignature:
                return False
            return True
        _, at = _take(blob, at)  # the curve name
        point, _ = _take(blob, at)
        inner, _ = _take(signature, len(name) + 4)
        r, next_at = _take(inner, 0)
        s, _ = _take(inner, next_at)
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        encoded = encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big"))
        try:
            public.verify(encoded, exchange, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    def run(self, sock: socket.socket) -> None:
        """Speak to the server; record why we stopped in ``self.failure``."""
        sock.sendall(b"SSH-2.0-pqlatte-test\r\n")
        server_ident = server.read_ident(sock)
        mine = kexinit(self.kex, self.host_keys, self.cipher)
        sock.sendall(server.pack(mine))
        theirs = server.read_packet(sock)

        ek, dk = self.kem.keygen()
        classical_public, classical_key = self._classical()
        init = ek + classical_public
        sock.sendall(server.pack(bytes([server.MSG_KEX_HYBRID_INIT]) + _string(init)))

        reply = server.read_packet(sock)
        if not reply or reply[0] != server.MSG_KEX_HYBRID_REPLY:
            self.failure = "no reply"
            return
        blob, at = _take(reply, 1)
        s_reply, at = _take(reply, at)
        signature, _ = _take(reply, at)
        ciphertext = s_reply[: -server.classical_bytes(self.kex)]
        peer = s_reply[-server.classical_bytes(self.kex) :]

        kem_secret = (
            honest_secret(self.kem, dk, ciphertext)
            if self.broken
            else self.kem.decaps(dk, ciphertext)
        )
        secret = _string(server.digest(self.kex, kem_secret + self._shared(classical_key, peer)))
        exchange = server.exchange_hash(
            self.kex,
            server.Transcript(
                client_ident=b"SSH-2.0-pqlatte-test",
                server_ident=server_ident,
                client_kexinit=mine,
                server_kexinit=theirs,
                key_blob=blob,
                client_init=init,
                reply=s_reply,
                secret=secret,
            ),
        )
        if not self._verify(blob, signature, exchange):
            self.failure = "incorrect signature"
            return

        sock.sendall(server.pack(bytes([server.MSG_NEWKEYS])))
        sock.sendall(self._first_packet(secret, exchange))

    def _first_packet(self, secret: bytes, exchange: bytes) -> bytes:
        """SSH_MSG_SERVICE_REQUEST under the keys both sides should now share."""
        key = server.derive(self.kex, secret, exchange, b"C", 32)
        payload = bytes([5]) + _string(b"ssh-userauth")
        if self.cipher == "aes256-ctr":
            iv = server.derive(self.kex, secret, exchange, b"A", 16)
            mac_key = server.derive(self.kex, secret, exchange, b"E", 32)
            # In CTR mode the length is encrypted too, so it is padded with the rest.
            padding = 16 - ((len(payload) + 5) % 16)
            if padding < 4:
                padding += 16
            plain = (
                struct.pack(">I", len(payload) + padding + 1)
                + bytes([padding])
                + payload
                + b"\x00" * padding
            )
            mac = crypto_hmac.HMAC(mac_key, hashes.SHA256())
            # Three packets went before this one: KEXINIT, the key exchange init, NEWKEYS.
            mac.update(struct.pack(">I", 3) + plain)
            return Cipher(AES(key), CTR(iv)).encryptor().update(plain) + mac.finalize()
        iv = server.derive(self.kex, secret, exchange, b"A", 12)
        padding = 16 - ((len(payload) + 1) % 16)
        if padding < 4:
            padding += 16
        plain = bytes([padding]) + payload + b"\x00" * padding
        length = struct.pack(">I", len(plain))
        return length + AESGCM(key).encrypt(iv, plain, length)
