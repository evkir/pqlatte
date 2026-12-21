import pytest

from pqlatte.ssh import PQ_KEX, parse_probe
from pqlatte.tls import classify
from pqlatte.verdict import Verdict

MLKEM_FIRST = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256")
SNTRUP_FIRST = ("sntrup761x25519-sha512@openssh.com", "curve25519-sha256")


def test_parse_probe() -> None:
    o = parse_probe("ok=1 kex=mlkem768x25519-sha256", "p", MLKEM_FIRST)
    assert o.ok
    assert o.group == "mlkem768x25519-sha256"
    assert o.pq_selected
    assert o.engine == "openssh-ssh"
    o = parse_probe("ok=0 kex=-", "p", MLKEM_FIRST)
    assert not o.ok
    assert o.group is None


@pytest.mark.parametrize("line", ["ok=1 group=X25519 hrr=0", "ok=1 kex=", "ok=3 kex=a"])
def test_parse_probe_rejects_tls_or_garbage(line: str) -> None:
    with pytest.raises(ValueError, match="unparseable"):
        parse_probe(line, "p", MLKEM_FIRST)


def test_pq_kex_names() -> None:
    assert "mlkem768x25519-sha256" in PQ_KEX
    assert "curve25519-sha256" not in PQ_KEX


def test_sntrup_counts_as_pq_kex() -> None:
    o = parse_probe("ok=1 kex=sntrup761x25519-sha512@openssh.com", "p", SNTRUP_FIRST)
    assert classify("t", o, pq_capable=True).verdict is Verdict.NEGOTIATED


def test_old_client_against_mlkem_only_server_is_supported() -> None:
    # Server dropped sntrup for policy reasons; a 9.x client falls back to curve25519.
    o = parse_probe("ok=1 kex=curve25519-sha256", "p", SNTRUP_FIRST)
    assert classify("t", o, pq_capable=True).verdict is Verdict.SUPPORTED


def test_tls_names_are_not_ssh_pq() -> None:
    o = parse_probe("ok=1 kex=X25519MLKEM768", "p", ("X25519MLKEM768",))
    assert not o.offers_pq
