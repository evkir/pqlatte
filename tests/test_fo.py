import hashlib
import json
from pathlib import Path

import pytest

from pqlatte import fo
from pqlatte.fo import Scheme

WYCHEPROOF = Path(__file__).parent / "fixtures" / "wycheproof" / "mlkem_768_implicit_rejection.json"


def vectors() -> list[dict[str, str]]:
    tests: list[dict[str, str]] = json.loads(WYCHEPROOF.read_text())["tests"]
    return tests


def malleable() -> list[dict[str, str]]:
    return [t for t in vectors() if "MalleableCiphertext" in t["flags"]]


def test_fixture_has_the_malleable_ciphertext_group() -> None:
    assert len(malleable()) == 8


@pytest.mark.parametrize("t", malleable(), ids=lambda t: f"tc{t['tcId']}")
def test_mlkem_rejection_key_matches_wycheproof(t: dict[str, str]) -> None:
    dk, c = bytes.fromhex(t["dk"]), bytes.fromhex(t["c"])
    assert fo.implicit_rejection_key(Scheme.MLKEM, 768, dk, c).hex() == t["K"]


def test_dk_carries_z_from_the_seed() -> None:
    t = vectors()[0]
    # Wycheproof seeds are d || z; FIPS 203 stores z as the last 32 bytes of dk.
    assert t["dk"][-64:] == t["seed"][64:]


def test_kyber_r3_hashes_the_ciphertext_first() -> None:
    dk = bytes(range(256)) * 9 + bytes(96)
    c = bytes(1088)
    z = dk[-32:]
    want = hashlib.shake_256(z + hashlib.sha3_256(c).digest()).digest(32)
    assert fo.implicit_rejection_key(Scheme.KYBER_R3, 768, dk, c) == want
    assert want != fo.implicit_rejection_key(Scheme.MLKEM, 768, dk, c)


@pytest.mark.parametrize(
    ("level", "ek", "dk", "ct"),
    [(512, 800, 1632, 768), (768, 1184, 2400, 1088), (1024, 1568, 3168, 1568)],
)
def test_sizes_match_fips_203_table_3(level: int, ek: int, dk: int, ct: int) -> None:
    assert (fo.ek_bytes(level), fo.dk_bytes(level), fo.CIPHERTEXT_BYTES[level]) == (ek, dk, ct)


def test_rejection_key_checks_lengths() -> None:
    with pytest.raises(ValueError, match="dk must be 2400"):
        fo.implicit_rejection_key(Scheme.MLKEM, 768, bytes(10), bytes(1088))
    with pytest.raises(ValueError, match="ciphertext must be 1088"):
        fo.implicit_rejection_key(Scheme.MLKEM, 768, bytes(2400), bytes(1087))
    with pytest.raises(ValueError, match="unknown level 256"):
        fo.dk_bytes(256)


def test_display_name() -> None:
    assert fo.display_name(Scheme.MLKEM, 512) == "ML-KEM-512"
    assert fo.display_name(Scheme.KYBER_R3, 768) == "Kyber-768"


def test_flip() -> None:
    assert fo.flip(b"\x00\x00", 1) == b"\x00\x01"
    assert fo.flip(b"\x0f", 0, 0x80) == b"\x8f"
    with pytest.raises(ValueError, match="outside"):
        fo.flip(b"\x00", 1)
    with pytest.raises(ValueError, match="non-zero"):
        fo.flip(b"\x00", 0, 0)
