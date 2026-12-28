from collections.abc import Callable

import pytest

from pqlatte import ssh_algorithms as alg


@pytest.mark.parametrize(
    ("judge", "sound", "weak", "unknown"),
    [
        (
            alg.kex_weakness,
            "mlkem768x25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 "
            "diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha256 "
            "gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==",
            "diffie-hellman-group1-sha1 diffie-hellman-group-exchange-sha1 rsa1024-sha1 "
            "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
            "kex@vendor.example",
        ),
        (
            alg.host_key_weakness,
            "rsa-sha2-512 ecdsa-sha2-nistp521 ssh-ed25519 ssh-mldsa44-ed25519 "
            "ssh-rsa-sha256@ssh.com",
            "ssh-rsa ssh-rsa-cert-v01@openssh.com ssh-dss",
            "x509v3-sign-rsa",
        ),
        (
            alg.cipher_weakness,
            "aes128-cbc aes256-gcm@openssh.com chacha20-poly1305@openssh.com",
            "arcfour arcfour256 3des-cbc blowfish-cbc cast128-cbc none",
            "cipher@vendor.example",
        ),
        (
            alg.mac_weakness,
            "hmac-sha1 hmac-sha2-256-etm@openssh.com umac-64@openssh.com hmac-sha512@ssh.com",
            "hmac-md5 hmac-md5-96-etm@openssh.com none",
            "mac@vendor.example",
        ),
    ],
)
def test_every_name_is_sound_weak_or_unknown(
    judge: Callable[[str], str | None], sound: str, weak: str, unknown: str
) -> None:
    assert {n: judge(n) for n in sound.split()} == dict.fromkeys(sound.split(), "")
    assert all(judge(n) for n in weak.split())
    assert judge(unknown) is None
