import dataclasses
import socket
import struct
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqlatte import client_fo, fo
from pqlatte.client_fo import Reaction
from pqlatte.engines import ssh_server as server
from pqlatte.engines.ssh_server import ProtocolError
from tests import ssh_client

KEX = "mlkem768x25519-sha256"


def _run(
    kex: str = KEX,
    *,
    broken: bool = False,
    probe: tuple[int, int] | None = None,
    host_keys: str | None = None,
    cipher: str = server.CIPHERS[0],
    timeout: float = 20.0,
) -> tuple[server.Outcome, str | None]:
    """One key exchange between the engine and the test client."""
    ours, theirs = socket.socketpair()
    ours.settimeout(timeout)
    theirs.settimeout(timeout)
    outcome: list[server.Outcome] = []
    thread = threading.Thread(target=lambda: outcome.append(server.handshake(ours, kex, probe)))
    thread.start()
    client = ssh_client.Client(kex, broken=broken, host_keys=host_keys, cipher=cipher)
    try:
        client.run(theirs)
    except (ProtocolError, OSError) as exc:  # pragma: no cover - only on a broken run
        client.failure = repr(exc)
    theirs.close()
    thread.join(25)
    ours.close()
    return outcome[0], client.failure


def test_the_engine_names_the_key_exchanges_it_can_answer() -> None:
    assert server.algorithms() == tuple(server._CURVES)
    assert set(server.algorithms()) == set(client_fo.KEX)


@pytest.mark.parametrize("kex", server.algorithms())
def test_the_traditional_half_has_the_length_the_curve_asks_for(kex: str) -> None:
    expected = {"mlkem768x25519-sha256": 32, "mlkem768nistp256-sha256": 65}
    assert server.classical_bytes(kex) == expected.get(kex, 97)
    assert server.ml_kem_offset(kex) == 0


def test_the_hash_follows_the_name_of_the_key_exchange() -> None:
    assert len(server.digest("mlkem768x25519-sha256", b"")) == 32
    assert len(server.digest("mlkem1024nistp384-sha384", b"")) == 48


@pytest.mark.parametrize("kex", server.algorithms())
def test_a_control_exchange_finishes_and_a_probe_does_not(kex: str) -> None:
    level = client_fo.level_of(kex)
    outcome, failure = _run(kex)
    assert outcome.reaction is Reaction.FINISHED
    assert failure is None
    outcome, failure = _run(kex, probe=client_fo.coefficient_probe(level, 255))
    assert outcome.reaction is Reaction.ABORTED
    assert failure == "incorrect signature"


@pytest.mark.parametrize("kex", server.algorithms())
def test_a_client_that_skips_the_re_encryption_check_is_caught(kex: str) -> None:
    level = client_fo.level_of(kex)
    outcome, failure = _run(kex, broken=True, probe=client_fo.coefficient_probe(level, 255))
    assert outcome.reaction is Reaction.FINISHED
    assert "under our key" in outcome.detail
    assert failure is None


@pytest.mark.parametrize("cipher", server.CIPHERS)
def test_both_ciphers_carry_the_client_answer(cipher: str) -> None:
    outcome, failure = _run(cipher=cipher)
    assert outcome.reaction is Reaction.FINISHED
    assert failure is None
    level = client_fo.level_of(KEX)
    probed, _ = _run(cipher=cipher, probe=client_fo.coefficient_probe(level, 255))
    assert probed.reaction is Reaction.ABORTED


def test_the_cipher_is_the_clients_first_choice_we_have() -> None:
    assert server.cipher_algorithm(("aes256-ctr", "aes256-gcm@openssh.com")) == "aes256-ctr"
    assert server.cipher_algorithm(("chacha20-poly1305@openssh.com", "aes256-ctr")) == "aes256-ctr"
    assert server.cipher_algorithm(("aes128-cbc",)) is None


def test_a_client_without_our_mac_is_unclear_unless_it_takes_gcm() -> None:
    payload = ssh_client.kexinit(KEX, cipher="aes256-ctr")
    offer = server.parse_kexinit(payload.replace(b"hmac-sha2-256", b"hmac-sha1\x00\x00\x00\x00"))
    refused = server._unusable(offer, KEX)
    assert refused is not None
    assert "hmac-sha2-256" in refused.detail


def test_an_ecdsa_host_key_works_when_the_client_takes_no_ed25519() -> None:
    outcome, failure = _run(host_keys="ecdsa-sha2-nistp256")
    assert outcome.reaction is Reaction.FINISHED
    assert failure is None


def test_a_client_that_accepts_no_host_key_of_ours_leaves_it_unclear() -> None:
    # The server answers nothing, so the client waits out its own timeout.
    outcome, _ = _run(host_keys="ssh-dss", timeout=0.5)
    assert outcome.reaction is Reaction.UNCLEAR
    assert "accepts none of" in outcome.detail


def test_a_client_that_does_not_offer_the_key_exchange_says_so() -> None:
    offer = server.parse_kexinit(ssh_client.kexinit("curve25519-sha256"))
    assert server._unusable(offer, KEX) == server.Outcome(
        Reaction.NO_PQ_SHARE, f"the client did not offer {KEX}"
    )


def test_a_client_that_takes_no_cipher_of_ours_leaves_it_unclear() -> None:
    offer = server.parse_kexinit(ssh_client.kexinit(KEX, cipher="aes128-cbc"))
    refused = server._unusable(offer, KEX)
    assert refused is not None
    assert refused.reaction is Reaction.UNCLEAR
    assert server.CIPHERS[0] in refused.detail


def test_a_client_that_can_do_everything_we_need_is_usable() -> None:
    assert server._unusable(server.parse_kexinit(ssh_client.kexinit(KEX)), KEX) is None


def test_a_guessed_first_packet_is_reported() -> None:
    offer = server.parse_kexinit(ssh_client.kexinit(KEX)[:-5] + b"\x01" + b"\x00" * 4)
    assert offer.guess_follows


def test_an_unknown_key_exchange_is_refused() -> None:
    with pytest.raises(ValueError, match="not a hybrid ML-KEM key exchange"):
        server.handshake(socket.socket(), "curve25519-sha256", None)


def test_host_keys_are_made_once_and_kept() -> None:
    keys = server.HostKeys()
    first = keys.get("ssh-ed25519")
    assert keys.get("ssh-ed25519") is first
    assert isinstance(first, ed25519.Ed25519PrivateKey)
    assert isinstance(keys.get("ecdsa-sha2-nistp256"), ec.EllipticCurvePrivateKey)
    with pytest.raises(ValueError, match="not a host key algorithm"):
        keys.get("ssh-rsa")


def test_the_host_key_algorithm_is_the_clients_first_choice_we_have() -> None:
    # The client's order decides, not ours: Go's x/crypto/ssh checks it.
    assert server.host_key_algorithm(("ecdsa-sha2-nistp256", "ssh-ed25519")) == (
        "ecdsa-sha2-nistp256"
    )
    assert server.host_key_algorithm(("ssh-ed25519", "ecdsa-sha2-nistp256")) == "ssh-ed25519"
    assert server.host_key_algorithm(("ssh-rsa", "ecdsa-sha2-nistp256")) == "ecdsa-sha2-nistp256"
    assert server.host_key_algorithm(("ssh-rsa",)) is None


def test_the_signature_algorithm_matches_the_one_the_client_chose() -> None:
    outcome, failure = _run(host_keys="ecdsa-sha2-nistp256,ssh-ed25519")
    assert outcome.reaction is Reaction.FINISHED
    assert failure is None


def test_a_packet_survives_the_round_trip() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(server.pack(b"\x05hello"))
        assert server.read_packet(theirs) == b"\x05hello"


def test_a_packet_is_padded_to_the_block_size() -> None:
    for size in range(1, 40):
        packet = server.pack(b"x" * size)
        assert len(packet) % 16 == 0
        assert packet[4] >= 4


def test_an_outsized_packet_is_refused() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(struct.pack(">I", 1 << 20) + b"\x00" * 16)
        with pytest.raises(ProtocolError, match="announced a"):
            server.read_packet(theirs)


def test_a_packet_whose_padding_does_not_fit_is_refused() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        body = bytes([200]) + b"\x00" * 15
        ours.sendall(struct.pack(">I", len(body)) + body)
        with pytest.raises(ProtocolError, match="padding length"):
            server.read_packet(theirs)


def test_the_identification_string_is_read_past_other_lines() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(b"a banner\r\nSSH-2.0-client\r\n")
        assert server.read_ident(theirs) == b"SSH-2.0-client"


def test_a_client_that_never_identifies_itself_is_refused() -> None:
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.sendall(b"x" * 300)
        with pytest.raises(ProtocolError, match="255 bytes"):
            server.read_ident(theirs)


def test_a_client_that_closes_before_identifying_itself_is_refused() -> None:
    ours, theirs = socket.socketpair()
    with theirs:
        ours.close()
        with pytest.raises(ProtocolError, match="closed the connection"):
            server.read_ident(theirs)


def test_a_truncated_kexinit_is_refused() -> None:
    payload = ssh_client.kexinit(KEX)
    with pytest.raises(ProtocolError, match="name-lists"):
        server.parse_kexinit(payload[:20])
    with pytest.raises(ProtocolError, match="not a KEXINIT"):
        server.parse_kexinit(b"\x01")
    with pytest.raises(ProtocolError, match="ran past"):
        server.parse_kexinit(payload[:17] + struct.pack(">I", 500))
    with pytest.raises(ProtocolError, match="first_kex_packet_follows"):
        server.parse_kexinit(payload[:-5])


@pytest.mark.parametrize("kex", server.algorithms())
def test_a_reply_has_the_shape_the_client_expects(kex: str) -> None:
    level = client_fo.level_of(kex)
    ek, _ = ssh_client.SETS[level].keygen()
    init = ek + _classical_public(kex)
    exchange = server.respond(kex, init, None)
    assert len(exchange.reply) == fo.CIPHERTEXT_BYTES[level] + server.classical_bytes(kex)
    assert len(exchange.secret) == 4 + len(server.digest(kex, b""))


def _classical_public(kex: str) -> bytes:
    chosen = server.curve(kex)
    if chosen is None:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    return (
        ec.generate_private_key(chosen)
        .public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )


@pytest.mark.parametrize("kex", server.algorithms())
def test_every_probe_falls_inside_the_ml_kem_part_of_the_reply(kex: str) -> None:
    level = client_fo.level_of(kex)
    for position, mask in client_fo.probes(level, 8):
        assert server.ml_kem_offset(kex) <= position < fo.CIPHERTEXT_BYTES[level]
        assert mask.bit_count() == 1


def test_a_client_init_of_the_wrong_length_is_refused() -> None:
    with pytest.raises(ProtocolError, match="C_INIT is"):
        server.respond(KEX, b"\x00" * 10, None)


def test_the_exchange_hash_changes_with_every_input() -> None:
    fields = [f.name for f in dataclasses.fields(server.Transcript)]
    values = dict.fromkeys(fields, b"a")
    base = server.exchange_hash(KEX, server.Transcript(**values))
    assert len(base) == 32
    for name in fields:
        changed = {**values, name: b"z"}
        assert server.exchange_hash(KEX, server.Transcript(**changed)) != base


def test_derived_keys_are_as_long_as_asked_and_differ_per_letter() -> None:
    secret, exchange = b"\x00\x00\x00\x01s", b"h" * 32
    first = server.derive(KEX, secret, exchange, b"A", 64)
    assert len(first) == 64
    assert first != server.derive(KEX, secret, exchange, b"B", 64)
    assert server.derive(KEX, secret, exchange, b"A", 12) == first[:12]


def test_an_encrypted_packet_with_bad_padding_is_refused() -> None:
    key, iv = b"k" * 32, b"i" * 12
    opener = server._GcmOpener(key, iv, b"m" * 32, 0)
    plain = bytes([250]) + b"x" * 15
    length = struct.pack(">I", len(plain))
    with pytest.raises(ProtocolError, match="padding length"):
        opener.open(length, AESGCM(key).encrypt(iv, plain, length))


def test_an_encrypted_packet_under_another_key_does_not_open() -> None:
    outcome, _ = _run_with_wrong_key()
    assert outcome.reaction is Reaction.ABORTED
    assert "does not decrypt" in outcome.detail


def _up_to_our_reply(sock: socket.socket) -> None:
    """Play a client as far as the server's reply, without checking it."""
    sock.sendall(b"SSH-2.0-pqlatte-test\r\n")
    server.read_ident(sock)
    sock.sendall(server.pack(ssh_client.kexinit(KEX)))
    server.read_packet(sock)
    ek, _ = ssh_client.SETS[client_fo.level_of(KEX)].keygen()
    init = ek + _classical_public(KEX)
    sock.sendall(
        server.pack(bytes([server.MSG_KEX_HYBRID_INIT]) + struct.pack(">I", len(init)) + init)
    )


def _run_with_wrong_key() -> tuple[server.Outcome, None]:
    """A client that finishes the exchange but encrypts under a key of its own."""
    ours, theirs = socket.socketpair()
    ours.settimeout(20)
    theirs.settimeout(20)
    outcome: list[server.Outcome] = []
    thread = threading.Thread(target=lambda: outcome.append(server.handshake(ours, KEX, None)))
    thread.start()
    _up_to_our_reply(theirs)
    server.read_packet(theirs)  # our reply
    server.read_packet(theirs)  # our NEWKEYS
    theirs.sendall(server.pack(bytes([server.MSG_NEWKEYS])))
    plain = bytes([11]) + b"\x05abc" + b"\x00" * 11
    length = struct.pack(">I", len(plain))
    theirs.sendall(length + AESGCM(b"z" * 32).encrypt(b"n" * 12, plain, length))
    thread.join(25)
    theirs.close()
    ours.close()
    return outcome[0], None


def test_a_client_that_says_nothing_after_our_reply_is_unclear() -> None:
    ours, theirs = socket.socketpair()
    ours.settimeout(0.5)
    outcome: list[server.Outcome] = []
    thread = threading.Thread(target=lambda: outcome.append(server.handshake(ours, KEX, None)))
    thread.start()
    theirs.settimeout(20)
    _up_to_our_reply(theirs)
    thread.join(25)
    theirs.close()
    ours.close()
    assert outcome[0].reaction is Reaction.UNCLEAR
    assert "said nothing in time" in outcome[0].detail
