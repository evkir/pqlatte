import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from pydantic import JsonValue

from pqlatte import pki
from pqlatte.classical import Family, Role, family, uses
from pqlatte.evidence import Evidence, EvidenceKind
from pqlatte.report import PackRun, classical_uses
from tests.fixtures.certs import issue


def ev(**data: JsonValue) -> Evidence:
    return Evidence(kind=EvidenceKind.INVENTORY, engine="e", summary="s", data=data)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("X25519", Family.ECC),
        ("prime256v1", Family.ECC),
        ("secp384r1", Family.ECC),
        ("curve25519-sha256@libssh.org", Family.ECC),
        ("ecdh-sha2-nistp256", Family.ECC),
        ("EC secp256r1", Family.ECC),
        ("ssh-ed25519", Family.ECC),
        ("gss-nistp256-sha256-x", Family.ECC),
        ("ffdhe2048", Family.FFDH),
        ("diffie-hellman-group14-sha256", Family.FFDH),
        ("gss-group14-sha256-x", Family.FFDH),
        ("RSA-2048", Family.RSA),
        ("ssh-dss", Family.DSA),
        ("X25519MLKEM768", None),
        ("sntrup761x25519-sha512", None),
        ("ssh-mldsa44-ed25519", None),
        ("kex@vendor.example", None),
    ],
)
def test_family(name: str, expected: Family | None) -> None:
    assert family(name) is expected


def test_uses_are_read_from_every_kind_of_evidence() -> None:
    ca = issue("ca", rsa.generate_private_key(65537, 2048))
    leaf = issue("leaf", ec.generate_private_key(ec.SECP256R1()), ca)
    chain: list[JsonValue] = [pki.describe(c[0]).model_dump(mode="json") for c in (leaf, ca)]
    suites: list[JsonValue] = [{"key_exchange": k} for k in ("RSA", "ECDH", "ECDH", "any")]
    evidence = [
        ev(ok=True, group="X25519"),
        ev(ok=False, group="X448"),
        ev(ok=True, group="X25519MLKEM768"),
        ev(ok=True, chain=chain),
        ev(ok=True, version="TLS 1.2", suites=suites),
        ev(ok=True, group="prime256v1"),
        ev(ok=True, groups=["secp256r1", "MLKEM768", "ffdhe2048"]),
        ev(ok=True, listed_kex=["diffie-hellman-group14-sha256"]),
        ev(ok=True, host_keys=[{"name": "RSA-3072"}]),
    ]
    assert [(u.family, u.role, u.algorithm) for u in uses("h", evidence)] == [
        (Family.ECC, Role.CERTIFICATE_KEY, "EC secp256r1"),
        (Family.ECC, Role.KEY_EXCHANGE, "ECDHE in TLS 1.2"),
        (Family.ECC, Role.KEY_EXCHANGE, "X25519"),
        (Family.ECC, Role.KEY_EXCHANGE, "secp256r1"),
        (Family.FFDH, Role.KEY_EXCHANGE, "diffie-hellman-group14-sha256"),
        (Family.FFDH, Role.KEY_EXCHANGE, "ffdhe2048"),
        (Family.RSA, Role.HOST_KEY, "RSA-3072"),
        (Family.RSA, Role.ISSUER_KEY, "RSA-2048"),
        (Family.RSA, Role.KEY_EXCHANGE, "RSA key transport in TLS 1.2"),
    ]


def test_packs_are_joined_per_target() -> None:
    runs = [
        PackRun.from_results(pack, "1", target, [ev(ok=True, group="X25519")])
        for target, pack in (("b:1", "p"), ("a:1", "p"), ("a:1", "q"))
    ]
    found = classical_uses([*runs, PackRun.failed("x", "1", "c:1", "broken")])
    assert [u.target for u in found] == ["b:1", "a:1"]
