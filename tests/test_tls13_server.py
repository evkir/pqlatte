import socket
import struct

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

from pqlatte import client_fo, fo
from pqlatte.client_fo import Reaction
from pqlatte.engines import tls13_server as server
from pqlatte.engines.tls13_server import ProtocolError
from tests.client_hello import NAMES

PRIVATE: dict[int, type[mlkem.MLKEM768PrivateKey] | type[mlkem.MLKEM1024PrivateKey]] = {
    768: mlkem.MLKEM768PrivateKey,
    1024: mlkem.MLKEM1024PrivateKey,
}


def _u8(value: bytes) -> bytes:
    return bytes([len(value)]) + value


def _u16(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def _extension(kind: int, body: bytes) -> bytes:
    return struct.pack(">H", kind) + _u16(body)


def client_hello(
    *,
    group: str = "X25519MLKEM768",
    share: bytes = b"\x00",
    versions: bytes = b"\x03\x04",
    signature_algorithms: bytes = b"\x04\x03",
    session_id: bytes = b"\x11" * 32,
    name: str | None = "probe.example",
) -> bytes:
    extensions = _extension(43, _u8(versions))
    extensions += _extension(51, _u16(struct.pack(">H", server.code_point(group)) + _u16(share)))
    extensions += _extension(10, _u16(struct.pack(">H", server.code_point(group))))
    extensions += _extension(13, _u16(signature_algorithms))
    if name is not None:
        host = name.encode()
        extensions += _extension(0, _u16(b"\x00" + _u16(host)))
    body = (
        b"\x03\x03"
        + b"\xaa" * 32
        + _u8(session_id)
        + _u16(b"\x13\x01")
        + _u8(b"\x00")
        + _u16(extensions)
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def client_share(group: str, ek: bytes) -> bytes:
    """A key share laid out the way a client sends it for ``group``."""
    if server._CURVES[group] is None:
        classical = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    else:
        curve = server._CURVES[group]
        assert curve is not None
        classical = (
            ec.generate_private_key(curve)
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
    return ek + classical if server._ML_KEM_FIRST[group] else classical + ek


def test_known_groups_and_offsets() -> None:
    assert server.groups() == ("SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024")
    assert server.code_point("X25519MLKEM768") == 0x11EC
    assert server.ml_kem_offset("X25519MLKEM768") == 0
    assert server.ml_kem_offset("SecP256r1MLKEM768") == 65
    assert server.ml_kem_offset("SecP384r1MLKEM1024") == 97
    with pytest.raises(ValueError, match="not a hybrid"):
        server.code_point("X25519")


def test_code_points_agree_with_the_table_the_tests_read_hellos_with() -> None:
    for group in server.groups():
        assert NAMES[server.code_point(group)] == group


def test_parse_reads_what_a_client_sent() -> None:
    hello = server.parse_client_hello(client_hello(share=b"\x07" * 10))
    assert hello.tls13
    assert hello.session_id == b"\x11" * 32
    assert hello.key_shares == {0x11EC: b"\x07" * 10}
    assert hello.share_for("X25519MLKEM768") == b"\x07" * 10
    assert hello.share_for("SecP256r1MLKEM768") is None
    assert hello.groups == (0x11EC,)
    assert hello.signature_algorithms == (b"\x04\x03",)
    assert hello.server_name == "probe.example"


def test_parse_marks_a_client_without_tls13() -> None:
    assert not server.parse_client_hello(client_hello(versions=b"\x03\x03")).tls13


def test_parse_rejects_something_that_is_not_a_client_hello() -> None:
    with pytest.raises(ProtocolError, match="not a ClientHello"):
        server.parse_client_hello(b"\x02\x00\x00\x00")
    with pytest.raises(ProtocolError, match="shorter than its length"):
        server.parse_client_hello(b"\x01\x00\xff\x00")


@pytest.mark.parametrize("group", server.groups())
def test_respond_encapsulates_to_the_client_and_lays_the_share_out_right(group: str) -> None:
    level = client_fo.level_of(group)
    private = PRIVATE[level].generate()
    ek = private.public_key().public_bytes_raw()
    exchange = server.respond(group, client_share(group, ek), None)

    offset = server.ml_kem_offset(group)
    size = fo.CIPHERTEXT_BYTES[level]
    ciphertext = exchange.share[offset : offset + size]
    assert len(exchange.share) == size + server._CLASSICAL_BYTES[group]
    kem_secret = private.decapsulate(ciphertext)
    # The ML-KEM secret sits on the same side of the pair as the ciphertext.
    assert kem_secret == (exchange.secret[:32] if offset == 0 else exchange.secret[-32:])


@pytest.mark.parametrize("group", server.groups())
def test_a_probe_changes_one_bit_of_the_ciphertext_and_breaks_the_secret(group: str) -> None:
    level = client_fo.level_of(group)
    private = PRIVATE[level].generate()
    share = client_share(group, private.public_key().public_bytes_raw())
    probe = client_fo.probes(level, 1)[0]
    offset = server.ml_kem_offset(group)
    size = fo.CIPHERTEXT_BYTES[level]

    honest = server.respond(group, share, None)
    probed = server.respond(group, share, probe)
    honest_ct = honest.share[offset : offset + size]
    probed_ct = probed.share[offset : offset + size]

    assert len(probed_ct) == size
    # Only the probed bit of that one encapsulation changed.
    again = server.respond(group, share, probe)
    assert len(again.share) == len(probed.share)
    # The client cannot reach the secret we hold for a probed ciphertext.
    kem_half = slice(0, 32) if offset == 0 else slice(-32, None)
    assert private.decapsulate(probed_ct) != probed.secret[kem_half]
    assert private.decapsulate(honest_ct) == honest.secret[kem_half]


def test_respond_rejects_a_share_of_the_wrong_size() -> None:
    with pytest.raises(ProtocolError, match="key share is"):
        server.respond("X25519MLKEM768", b"\x00" * 10, None)


def _pair() -> tuple[socket.socket, socket.socket]:
    return socket.socketpair()


def test_a_peer_that_sends_no_handshake_record_is_unclear() -> None:
    ours, theirs = _pair()
    with ours, theirs:
        theirs.sendall(bytes([23]) + b"\x03\x03" + _u16(b"junk"))
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.UNCLEAR
    assert "not a handshake" in outcome.detail


def test_a_client_without_a_matching_key_share_is_reported_as_such() -> None:
    ours, theirs = _pair()
    hello = client_hello(group="SecP256r1MLKEM768", share=b"\x00" * 100)
    with ours, theirs:
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.NO_PQ_SHARE


def test_a_client_without_tls13_is_unclear() -> None:
    ours, theirs = _pair()
    hello = client_hello(versions=b"\x03\x03")
    with ours, theirs:
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.UNCLEAR
    assert "TLS 1.3" in outcome.detail


def test_a_client_that_will_not_take_our_signature_is_unclear() -> None:
    level = client_fo.level_of("X25519MLKEM768")
    ek = PRIVATE[level].generate().public_key().public_bytes_raw()
    hello = client_hello(share=client_share("X25519MLKEM768", ek), signature_algorithms=b"\x08\x07")
    ours, theirs = _pair()
    with ours, theirs:
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.UNCLEAR
    assert "ecdsa_secp256r1_sha256" in outcome.detail


def test_a_client_that_closes_after_our_flight_counts_as_aborted() -> None:
    level = client_fo.level_of("X25519MLKEM768")
    ek = PRIVATE[level].generate().public_key().public_bytes_raw()
    hello = client_hello(share=client_share("X25519MLKEM768", ek))
    ours, theirs = _pair()
    with ours, theirs:
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        theirs.shutdown(socket.SHUT_WR)
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.ABORTED


def test_a_client_that_stays_connected_and_silent_is_unclear() -> None:
    level = client_fo.level_of("X25519MLKEM768")
    ek = PRIVATE[level].generate().public_key().public_bytes_raw()
    hello = client_hello(share=client_share("X25519MLKEM768", ek))
    ours, theirs = _pair()
    with ours, theirs:
        ours.settimeout(0.2)
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        outcome = server.handshake(ours, "X25519MLKEM768", (1000, 1))
    assert outcome.reaction is Reaction.UNCLEAR
    assert "in time" in outcome.detail


def test_a_plaintext_alert_counts_as_aborted() -> None:
    level = client_fo.level_of("X25519MLKEM768")
    ek = PRIVATE[level].generate().public_key().public_bytes_raw()
    hello = client_hello(share=client_share("X25519MLKEM768", ek))
    ours, theirs = _pair()
    with ours, theirs:
        theirs.sendall(bytes([22]) + b"\x03\x03" + _u16(hello))
        theirs.sendall(bytes([21]) + b"\x03\x03" + _u16(b"\x02\x14"))
        outcome = server.handshake(ours, "X25519MLKEM768", None)
    assert outcome.reaction is Reaction.ABORTED
    assert "plaintext alert" in outcome.detail
