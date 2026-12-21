from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable
from pqlatte.engines.openssl import parse_s_client, parse_version

FIXTURES = Path(__file__).parent / "fixtures" / "s_client"


def transcript(name: str) -> str:
    return (FIXTURES / f"{name}.txt").read_text()


@pytest.mark.parametrize(
    ("name", "ok", "group", "hrr", "alert"),
    [
        ("pq_direct", True, "X25519MLKEM768", False, None),
        ("hrr_to_pq", True, "X25519MLKEM768", True, None),
        ("classical", True, "X25519", False, None),
        ("handshake_failure", False, None, False, "handshake_failure"),
        ("connect_refused", False, None, False, None),
    ],
)
def test_parse_s_client(
    name: str, ok: bool, group: str | None, hrr: bool, alert: str | None
) -> None:
    hs = parse_s_client(transcript(name))
    assert (hs.ok, hs.group, hs.hrr, hs.peer_alert) == (ok, group, hrr, alert)


def test_group_is_dropped_when_handshake_did_not_complete() -> None:
    hs = parse_s_client("Peer Temp Key: X25519, 253 bits\nNew, (NONE), Cipher is (NONE)\n")
    assert not hs.ok
    assert hs.group is None


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)\n", (3, 5, 10)),
        ("OpenSSL 3.0.13 30 Jan 2024", (3, 0, 13)),
    ],
)
def test_parse_version(text: str, version: tuple[int, int, int]) -> None:
    assert parse_version(text) == version


@pytest.mark.parametrize("text", ["LibreSSL 3.9.0", "", "OpenSSL 3.5"])
def test_parse_version_rejects_other_libraries(text: str) -> None:
    with pytest.raises(EngineUnavailable, match="not an OpenSSL"):
        parse_version(text)
