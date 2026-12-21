import stat
from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable
from pqlatte.engines.openssh import ENV_BINARY, OpenSSHEngine, parse_ssh, parse_version

FIXTURES = Path(__file__).parent / "fixtures" / "ssh"
SERVER_10_6 = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
)


def transcript(name: str) -> str:
    return (FIXTURES / f"{name}.txt").read_text()


@pytest.mark.parametrize(
    ("name", "ok", "kex", "refused", "server"),
    [
        ("mlkem", True, "mlkem768x25519-sha256", False, SERVER_10_6),
        ("classical_fallback", True, "curve25519-sha256", False, None),
        ("no_kex_match", False, None, True, ("curve25519-sha256",)),
        ("no_hostkey_match", False, None, False, SERVER_10_6),
        ("connect_refused", False, None, False, ()),
    ],
)
def test_parse_ssh(
    name: str, ok: bool, kex: str | None, refused: bool, server: tuple[str, ...] | None
) -> None:
    r = parse_ssh(transcript(name))
    assert (r.ok, r.kex, r.refused) == (ok, kex, refused)
    if server is not None:
        assert r.server_kex == server
    assert not any(a.startswith(("ext-info", "kex-strict")) for a in r.server_kex)


def test_parse_ssh_accepts_crlf() -> None:
    r = parse_ssh(transcript("mlkem").replace("\n", "\r\n"))
    assert (r.ok, r.kex, r.server_kex) == (True, "mlkem768x25519-sha256", SERVER_10_6)


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("OpenSSH_10.6p2, without OpenSSL\n", (10, 6)),
        ("OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13 30 Jan 2024", (9, 6)),
    ],
)
def test_parse_version(text: str, version: tuple[int, int]) -> None:
    assert parse_version(text) == version


@pytest.mark.parametrize("text", ["", "Dropbear v2025.88", "OpenSSH_x"])
def test_parse_version_rejects_other_clients(text: str) -> None:
    with pytest.raises(EngineUnavailable, match="not an OpenSSH"):
        parse_version(text)


def fake_ssh(tmp_path: Path, version: str, body: str) -> str:
    """A stand-in ssh: answers -V on stderr and plays a canned run."""
    script = tmp_path / "ssh"
    script.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = -V ]; then echo "OpenSSH_{version}, without OpenSSL" >&2; exit 0; fi\n'
        'printf "%s\\n" "$@" > "$(dirname "$0")/argv"\n'
        f"{body}\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def test_engine_runs_ssh_hardened(tmp_path: Path) -> None:
    fixture = FIXTURES / "mlkem.txt"
    engine = OpenSSHEngine(fake_ssh(tmp_path, "10.6p2", f"cat '{fixture}' >&2; exit 255"))
    assert engine.version == (10, 6)
    r = engine.key_exchange("::1", 2222, ("mlkem768x25519-sha256", "x"), timeout_s=4.7)
    assert (r.ok, r.kex) == (True, "mlkem768x25519-sha256")
    argv = (tmp_path / "argv").read_text().splitlines()
    assert argv[:3] == ["-vv", "-F", "none"]
    for opt in ("IdentityFile=none", "IdentityAgent=none", "PasswordAuthentication=no"):
        assert opt in argv
    assert "ConnectTimeout=4" in argv
    assert "KexAlgorithms=mlkem768x25519-sha256,x" in argv
    assert argv[argv.index("-p") + 1] == "2222"
    assert argv[-5:] == ["-l", "pqlatte", "--", "::1", "true"]


def test_engine_timeout_is_not_a_refusal(tmp_path: Path) -> None:
    engine = OpenSSHEngine(fake_ssh(tmp_path, "10.6p2", "sleep 5"))
    r = engine.key_exchange("h", 22, ("mlkem768x25519-sha256",), timeout_s=0.1)
    assert (r.ok, r.refused, r.transcript) == (False, False, "")


def test_engine_rejects_ssh_without_mlkem(tmp_path: Path) -> None:
    with pytest.raises(EngineUnavailable, match=r"9\.6 has no mlkem768x25519"):
        OpenSSHEngine(fake_ssh(tmp_path, "9.6p1", "exit 0"))


def test_engine_binary_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = fake_ssh(tmp_path, "9.9p1", "exit 0")
    monkeypatch.setenv(ENV_BINARY, binary)
    assert OpenSSHEngine().binary == binary


def test_engine_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_BINARY, raising=False)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(EngineUnavailable, match="not found"):
        OpenSSHEngine()
