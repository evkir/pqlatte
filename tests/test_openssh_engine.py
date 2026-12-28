import base64
import re
import stat
from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable, TargetBlocked
from pqlatte.engines.openssh import (
    ENV_BINARY,
    HostKey,
    OpenSSHEngine,
    parse_algorithms,
    parse_known_host,
    parse_ssh,
    parse_version,
)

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
    "words", ["SSH2_MSG_NEWKEYS received", "no matching key exchange method found"]
)
def test_words_in_the_server_version_are_not_events(words: str) -> None:
    """A server that lists ML-KEM and hangs up must not look like a finished exchange."""
    events = ("debug1: SSH2_MSG_NEWKEYS received\n", "Unable to negotiate")
    lines = transcript("mlkem").splitlines(keepends=True)
    cut = "".join(x for x in lines if not x.startswith(events))
    spoofed = re.sub(r"(remote software version ).*", rf"\g<1>{words}", cut)
    assert spoofed.count(words) == 1
    r = parse_ssh(spoofed)
    assert (r.ok, r.kex, r.refused) == (False, None, False)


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
    assert engine.name == "openssh-ssh 10.6p2"
    r = engine.key_exchange("::1", 2222, ("mlkem768x25519-sha256", "x"), timeout_s=4.7)
    assert (r.ok, r.kex) == (True, "mlkem768x25519-sha256")
    argv = (tmp_path / "argv").read_text().splitlines()
    assert argv[:3] == ["-vv", "-F", "none"]
    for opt in ("IdentityFile=none", "IdentityAgent=none", "PasswordAuthentication=no"):
        assert opt in argv
    assert "ConnectTimeout=4" in argv
    assert "KexAlgorithms=mlkem768x25519-sha256,x" in argv
    assert int(argv[argv.index("-p") + 1]) != 2222  # the relay's port
    assert argv[-5:] == ["-l", "pqlatte", "--", "127.0.0.1", "true"]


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


def test_lists_are_the_servers_even_without_agreement() -> None:
    seen = parse_algorithms(transcript("legacy_no_cipher"))
    assert seen is not None
    assert seen.software == "OpenSSH_10.6"
    assert seen.kex[-1] == "diffie-hellman-group1-sha1"
    assert seen.host_keys[:3] == ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")
    assert (seen.ciphers, seen.macs) == (("3des-cbc",), ("hmac-md5", "hmac-sha2-256"))
    assert parse_algorithms(transcript("connect_refused")) is None


def test_what_dropbear_puts_between_its_key_exchanges_is_none() -> None:
    text = transcript("dropbear")
    assert "kexguess2@matt.ucc.asn.au" in text
    seen = parse_algorithms(text)
    assert seen is not None
    assert seen.software == "dropbear_2025.89"
    assert seen.kex[0] == "sntrup761x25519-sha512"
    assert seen.kex[-1] == "diffie-hellman-group14-sha256"
    assert parse_ssh(text).server_kex == seen.kex


def known_host(key_type: str, *fields: bytes) -> str:
    blob = b"".join(len(f).to_bytes(4) + f for f in (key_type.encode(), *fields))
    return f"[127.0.0.1]:22 {key_type} {base64.b64encode(blob).decode()}"


def test_known_host_key_sizes() -> None:
    modulus = b"\x00" + (1 << 1023).to_bytes(128)
    assert parse_known_host(known_host("ssh-rsa", b"\x03", modulus)) == HostKey("ssh-rsa", 1024)
    assert parse_known_host(known_host("ssh-ed25519", b"k" * 32)) == HostKey("ssh-ed25519", None)


@pytest.mark.parametrize("line", ["", "h ssh-rsa", "h ssh-rsa !!", "h ssh-rsa AAAACQ=="])
def test_bad_known_hosts_line(line: str) -> None:
    with pytest.raises(ValueError, match="not a known_hosts line"):
        parse_known_host(line)


# Answers -Q, and like ssh writes the host key to the first UserKnownHostsFile.
INVENTORY_SSH = """
case "$2" in HostKeyAlgorithms) echo ssh-ed25519; exit;; kex|cipher|mac) echo "$2-a"; exit;; esac
for a in "$@"; do case "$a" in
  UserKnownHostsFile=/dev/null) exit 0;;
  UserKnownHostsFile=*) echo 'KEY' > "${a#*=}"; exit 0;;
esac; done
"""


def test_host_key_offers_everything_and_reads_the_file(tmp_path: Path) -> None:
    body = INVENTORY_SSH.replace("KEY", known_host("ssh-ed25519", b"k" * 32))
    engine = OpenSSHEngine(fake_ssh(tmp_path, "10.6p2", body))
    assert engine.host_key("h", 22, ("ssh-ed25519", "ssh-new"), 5) == HostKey("ssh-ed25519", None)
    argv = (tmp_path / "argv").read_text().splitlines()
    for opt in ("HostKeyAlgorithms=ssh-ed25519", "KexAlgorithms=kex-a", "Ciphers=cipher-a"):
        assert opt in argv
    assert "PubkeyAuthentication=no" in argv
    assert engine.host_key("h", 22, ("ssh-new",), 5) is None
    assert engine.can_ask_for(("ssh-ed25519", "ssh-new"))
    assert not engine.can_ask_for(("ssh-new",))


def test_no_host_key_without_a_key_exchange(tmp_path: Path) -> None:
    body = 'if [ "$1" = -Q ]; then echo ssh-ed25519; fi; exit 255'
    engine = OpenSSHEngine(fake_ssh(tmp_path, "10.6p2", body))
    assert engine.host_key("h", 22, ("ssh-ed25519",), 5) is None
    assert engine.algorithms("h", 22, 5) is None


def test_a_blocked_address_is_an_error_not_an_answer(tmp_path: Path) -> None:
    line = "debug1: kex_exchange_identification: banner line 0: Not allowed at this time"
    engine = OpenSSHEngine(fake_ssh(tmp_path, "10.6p2", f"echo '{line}' >&2; exit 255"))
    with pytest.raises(TargetBlocked, match="connections_per_minute"):
        engine.key_exchange("h", 22, ("curve25519-sha256",), 5)
