from pathlib import Path

import pytest

from pqlatte.tls_suites import TLS13_SUITES, Version, Weakness, parse_suites

SUITES = {
    s.name: s
    for s in parse_suites((Path(__file__).parent / "fixtures/openssl_ciphers.txt").read_text())
}


@pytest.mark.parametrize(
    ("name", "weaknesses"),
    [
        ("ECDHE-RSA-AES128-GCM-SHA256", set()),
        ("RC4-SHA", {Weakness.CIPHER}),
        ("DES-CBC3-SHA", {Weakness.CIPHER}),
        ("AECDH-AES128-SHA", {Weakness.ANONYMOUS}),
        ("NULL-SHA", {Weakness.NO_ENCRYPTION}),
    ],
)
def test_weaknesses(name: str, weaknesses: set[Weakness]) -> None:
    assert SUITES[name].weaknesses == weaknesses


def test_parse_reads_every_column() -> None:
    assert len(SUITES) == 5
    s = SUITES["ECDHE-RSA-AES128-GCM-SHA256"]
    assert (s.id, s.key_exchange, s.authentication) == ("0xC0,0x2F", "ECDH", "RSA")
    assert (s.encryption, s.cipher, s.mac) == ("AESGCM(128)", "AESGCM", "AEAD")


def test_tls13_suites_are_sound() -> None:
    assert not any(s.weaknesses for s in TLS13_SUITES)
    assert len({s.id for s in TLS13_SUITES}) == 5


def test_versions() -> None:
    assert [v.label for v in Version] == ["SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]
    assert [v.number for v in Version if v.deprecated] == ["3.0", "1.0", "1.1"]
