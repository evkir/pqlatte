import stat
from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable
from pqlatte.engines.openssl import (
    ENV_BINARY,
    OpenSSLEngine,
    parse_certificates,
    parse_s_client,
    parse_version,
)
from pqlatte.tls import Offer, offer

FIXTURES = Path(__file__).parent / "fixtures" / "s_client"


def transcript(name: str) -> str:
    return (FIXTURES / f"{name}.txt").read_text()


@pytest.mark.parametrize(
    ("name", "ok", "group", "hrr", "alert"),
    [
        ("pq_direct", True, "X25519MLKEM768", False, None),
        ("hrr_to_pq", True, "X25519MLKEM768", True, None),
        ("classical", True, "X25519", False, None),
        ("hrr_to_p256_hybrid", True, "SecP256r1MLKEM768", True, None),
        ("hrr_to_secp384r1", True, "secp384r1", True, None),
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


def fake_openssl(tmp_path: Path, version: str, s_client: str) -> str:
    """A stand-in binary: answers `version` and plays a canned s_client run."""
    script = tmp_path / "openssl"
    script.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = version ]; then echo "OpenSSL {version} 1 Dec 2026"; exit 0; fi\n'
        'printf "%s\\n" "$*" > "$(dirname "$0")/argv"\n'
        f"{s_client}\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def test_engine_runs_s_client_and_parses(tmp_path: Path) -> None:
    fixture = FIXTURES / "hrr_to_pq.txt"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", f"cat '{fixture}'; exit 0"))
    assert engine.version == (3, 5, 10)
    hs = engine.handshake(
        "::1", 4433, Offer(("X25519", "X25519MLKEM768"), ("X25519",)), timeout_s=5
    )
    assert (hs.ok, hs.group, hs.hrr) == (True, "X25519MLKEM768", True)
    argv = (tmp_path / "argv").read_text().split()
    assert argv == [
        "s_client",
        "-connect",
        "[::1]:4433",
        "-tls1_3",
        "-groups",
        "*X25519:X25519MLKEM768",
        "-msg",
    ]


def test_engine_reads_stderr_too(tmp_path: Path) -> None:
    fixture = FIXTURES / "connect_refused.txt"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", f"cat '{fixture}' >&2; exit 1"))
    hs = engine.handshake("127.0.0.1", 1, offer("X25519MLKEM768"), timeout_s=5)
    assert "Connection refused" in hs.transcript
    assert not hs.ok


def test_engine_timeout_is_not_a_refusal(tmp_path: Path) -> None:
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", "sleep 5"))
    hs = engine.handshake("127.0.0.1", 4433, offer("X25519MLKEM768"), timeout_s=0.2)
    assert (hs.ok, hs.peer_alert, hs.transcript) == (False, None, "")


def test_engine_rejects_old_openssl(tmp_path: Path) -> None:
    with pytest.raises(EngineUnavailable, match=r"3\.0\.13 has no ML-KEM"):
        OpenSSLEngine(fake_openssl(tmp_path, "3.0.13", "exit 0"))


def test_engine_binary_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = fake_openssl(tmp_path, "3.6.2", "exit 0")
    monkeypatch.setenv(ENV_BINARY, binary)
    assert OpenSSLEngine().binary == binary


def test_engine_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_BINARY, raising=False)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(EngineUnavailable, match="not found"):
        OpenSSLEngine()


def test_certificates_asks_for_the_signature_algorithms(tmp_path: Path) -> None:
    log = tmp_path / "args"
    script = f'echo "$@" > {log}; cat {FIXTURES}/cert_mldsa.txt'
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", script))
    seen = engine.certificates("::1", 443, ("mldsa65", "mldsa87"), 5)
    assert (seen.ok, seen.version, seen.signature_scheme) == (True, "TLSv1.3", "mldsa65")
    assert len(seen.pems) == 2
    args = log.read_text()
    assert "-connect [::1]:443" in args
    assert "-sigalgs mldsa65:mldsa87" in args


def test_certificates_timeout(tmp_path: Path) -> None:
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", "exec sleep 5"))
    assert engine.certificates("h", 1, ("mldsa65",), 0.2).error == "timed out"


def test_certificates_behind_an_old_suite_are_read() -> None:
    """s_client says "New, SSLv3" for AES128-SHA over TLS 1.2."""
    seen = parse_certificates(transcript("cert_tls12_old_suite"))
    assert (seen.ok, seen.version, len(seen.pems)) == (True, "TLSv1.2", 1)


@pytest.mark.parametrize(("printed", "version"), [("TLSv1", "TLSv1.0"), ("SSLv3", "SSLv3")])
def test_old_protocol_names(printed: str, version: str) -> None:
    out = f"New, SSLv3, Cipher is AES128-SHA\nProtocol: {printed}\n"
    assert parse_certificates(out).version == version
