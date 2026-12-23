from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from pqlatte import pki
from pqlatte.pki import Certificate, Weakness
from tests.fixtures.certs import NOW, Key, issue, pem

EC = ec.generate_private_key(ec.SECP256R1())
CA = issue("ca", EC)


def rsa_key(bits: int) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, bits)


def fact(**changes: object) -> Certificate:
    """A sound P-256 certificate, with some facts replaced."""
    return pki.describe(issue("leaf", EC, CA)[0]).model_copy(update=changes)


@pytest.mark.parametrize(
    ("key", "want"),
    [
        (EC, ("EC secp256r1", "ECDSA/SHA-256", 256)),
        (rsa_key(2048), ("RSA-2048", "RSA/SHA-256", 2048)),
        (ed25519.Ed25519PrivateKey.generate(), ("Ed25519", "Ed25519", 256)),
    ],
)
def test_describe_names_key_and_signature(key: Key, want: tuple[str, str, int]) -> None:
    c = pki.describe(issue("x", key, san=("a.test", "10.0.0.1"))[0])
    assert (c.key_name, c.signature_name, c.key_bits) == want
    assert (c.subject, c.serial, c.names) == ("CN=x", "abc", ("a.test", "10.0.0.1"))
    assert c.self_issued
    assert not c.pq_key


def test_rsa_pss_signature_keeps_its_hash() -> None:
    c = pki.describe(issue("x", rsa_key(2048), pss=True)[0])
    assert c.signature_name == "RSA-PSS/SHA-256"


def test_every_nist_parameter_set_has_an_oid() -> None:
    names = list(pki.PQ_OIDS.values())
    assert len(names) == len(set(names)) == 15
    assert pki.PQ_OIDS["2.16.840.1.101.3.4.3.18"] == "ML-DSA-65"
    assert pki.PQ_OIDS["2.16.840.1.101.3.4.3.20"] == "SLH-DSA-SHA2-128s"
    assert pki.PQ_OIDS["2.16.840.1.101.3.4.3.31"] == "SLH-DSA-SHAKE-256f"


@pytest.mark.parametrize(
    ("changes", "want"),
    [
        ({}, []),
        ({"key": "RSA", "key_bits": 1024}, [(Weakness.KEY, "RSA-1024 key, at least 2048")]),
        ({"key": "RSA", "key_bits": 2048}, []),
        ({"curve": "secp192r1", "key_bits": 192}, [(Weakness.KEY, "EC secp192r1 key")]),
        ({"signature_hash": "SHA-1"}, [(Weakness.SIGNATURE, "signed with ECDSA/SHA-1")]),
        ({"signature_hash": "MD5", "issuer": "CN=leaf"}, []),  # its own signature
        ({"not_after": NOW - timedelta(days=1)}, [(Weakness.VALIDITY, "expired on 2026-12-22")]),
        ({"not_before": NOW + timedelta(days=1)}, [(Weakness.VALIDITY, "not valid before")]),
    ],
)
def test_problems(changes: dict[str, object], want: list[tuple[Weakness, str]]) -> None:
    found = pki.problems([fact(), fact(**changes)], NOW)
    assert [(p.weakness, p.position) for p in found] == [(w, 1) for w, _ in want]
    assert all(text in p.detail for p, (_, text) in zip(found, want, strict=True))


def test_what_is_not_recognised_is_never_judged() -> None:
    odd = fact(key="unknown", key_oid="1.2.3", key_bits=None, signature="unknown")
    assert pki.unknown_strength([fact(), odd]) == [
        "certificate 1: strength of unknown key 1.2.3 not known",
        "certificate 1: strength of unknown signature 1.2.840.10045.4.3.2 not known",
    ]
    assert pki.pq_summary([odd]) == "not fully recognised"
    assert fact(curve=None, key_bits=None).key_name == "EC unknown curve"


def test_links() -> None:
    leaf = issue("leaf", EC, CA)[0]
    impostor = issue("ca", ec.generate_private_key(ec.SECP256R1()))[0]
    assert pki.link_remarks([leaf, CA[0]]) == []
    assert pki.link_remarks([leaf, impostor]) == ["certificate 0 has a bad signature"]
    assert pki.link_remarks([leaf, leaf]) == ["certificate 0 is not issued by certificate 1"]


@pytest.mark.parametrize(
    ("host", "ok"),
    [
        ("a.test", True),
        ("A.TEST.", True),
        ("x.w.test", True),
        ("y.x.w.test", False),
        ("w.test", False),
        ("10.0.0.1", True),
        ("10.0.0.2", False),
        ("leaf", False),  # only the common name says so
    ],
)
def test_covers(host: str, ok: bool) -> None:
    c = pki.describe(issue("leaf", EC, CA, san=("a.test", "*.w.test", "10.0.0.1"))[0])
    assert pki.covers(c, host) is ok


def test_malformed_certificate_is_a_value_error() -> None:
    text = pem(CA[0]).splitlines()
    with pytest.raises(ValueError):  # noqa: PT011 - the library's text varies
        pki.load_chain(["\n".join([text[0], text[1], text[-1]])])
