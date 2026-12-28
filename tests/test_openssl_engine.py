import stat
from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable, StartTlsUnavailable, TargetBlocked
from pqlatte.engines.openssl import (
    ENV_BINARY,
    OpenSSLEngine,
    parse_certificates,
    parse_s_client,
    parse_selection,
    parse_version,
)
from pqlatte.tls import GROUPS, Offer, canonical, offer
from pqlatte.tls_suites import TLS13_SUITES, Version

FIXTURES = Path(__file__).parent / "fixtures" / "s_client"
# Every group, or a server that takes none of s_client's default ones refuses the
# hello for a reason that has nothing to do with its suites or certificates.
GROUPS_SENT = f"-groups *X25519MLKEM768:{':'.join(GROUPS[1:6])}:*X25519:{':'.join(GROUPS[7:])}"
GROUPS_SENT += ":brainpoolP256r1:brainpoolP384r1:brainpoolP512r1"


COMPLETE_REPORT = """\
CONNECTED(00000003)
<<< TLS 1.3, Handshake [length 04be], ServerHello
---
Certificate chain
 0 s:CN=real
-----BEGIN CERTIFICATE-----
cmVhbA==
-----END CERTIFICATE-----
---
Server certificate
subject=CN=real
---
Peer signature type: rsa_pss_rsae_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Early data was not sent
Verify return code: 18 (self-signed certificate)
---
"""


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
        ("java17_pq_only", False, None, False, "unexpected_message"),
    ],
)
def test_parse_s_client(
    name: str, ok: bool, group: str | None, hrr: bool, alert: str | None
) -> None:
    hs = parse_s_client(transcript(name))
    assert (hs.ok, hs.group, hs.hrr, hs.peer_alert) == (ok, group, hrr, alert)


def test_a_connection_closed_without_an_alert_is_told_apart() -> None:
    closed = transcript("closed_without_alert")
    assert parse_s_client(closed).closed
    assert parse_selection(closed).closed
    for other in ("java17_pq_only", "connect_refused", "pq_direct"):
        assert not parse_s_client(transcript(other)).closed
        assert not parse_selection(transcript(other)).closed
    # Closed after the ServerHello: the offer was good, something later was not.
    later = "<<< TLS 1.3, Handshake [length 007a], ServerHello\n" + closed
    assert not parse_s_client(later).closed


def test_group_is_dropped_when_handshake_did_not_complete() -> None:
    hs = parse_s_client("Peer Temp Key: X25519, 253 bits\nNew, (NONE), Cipher is (NONE)\n")
    assert not hs.ok
    assert hs.group is None


@pytest.mark.parametrize(
    ("line", "group"),
    [
        ("Peer Temp Key: DH, 2048 bits", "ffdhe2048"),
        ("Server Temp Key: DH, 8192 bits", "ffdhe8192"),
        ("Peer Temp Key: ECDH, brainpoolP256r1, 256 bits", "brainpoolP256r1"),
    ],
)
def test_groups_that_s_client_names_by_size_or_curve(line: str, group: str) -> None:
    # Seen with s_client 3.5.10, which prints no "Negotiated TLS1.3 group" for these.
    done = "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
    hs = parse_s_client(f"{line}\n---\n{done}")
    assert (hs.ok, hs.group) == (True, group)
    assert canonical(group) in GROUPS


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


@pytest.mark.parametrize("name", ["pq_direct", "certificates"])
def test_data_from_the_server_is_not_read_as_a_report(tmp_path: Path, name: str) -> None:
    """Sent together with the last handshake message, it lands behind s_client's report."""
    report = tmp_path / "report"
    report.write_text(COMPLETE_REPORT)
    imitation = tmp_path / "sent"
    imitation.write_bytes(
        b"\xff\xfe\n<<< TLS 1.3, Handshake [length 0058], ServerHello\n" * 2
        + b"-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"
    )
    engine = OpenSSLEngine(
        fake_openssl(tmp_path, "3.5.10", f"cat '{report}' '{imitation}'; echo DONE >&2")
    )
    if name == "pq_direct":
        hs = engine.handshake("h", 443, offer("X25519MLKEM768"), 5)
        assert (hs.ok, hs.group, hs.hrr) == (True, "X25519MLKEM768", False)
        assert hs.transcript.endswith("(self-signed certificate)\n---\n")
    else:
        seen = engine.certificates("h", 443, ("rsa_pss_rsae_sha256",), 5)
        assert seen.ok
        assert [p.splitlines()[1] for p in seen.pems] == ["cmVhbA=="]


def test_engine_connects_to_the_given_addresses_only(tmp_path: Path) -> None:
    """The first does not answer; the name goes into SNI and is not looked up again."""
    log = tmp_path / "log"
    body = f"echo \"$*\" >> '{log}'; case \"$*\" in *192.0.2.2*) echo 'CONNECTED(3)';; esac"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", body))
    engine.addresses = ("2001:db8::1", "192.0.2.2", "192.0.2.3")
    engine.handshake("a.test.", 443, offer("X25519"), 5)
    calls = [x.split(" -tls1_3")[0] for x in log.read_text().splitlines()]
    assert calls == [
        "s_client -connect [2001:db8::1]:443 -servername a.test",
        "s_client -connect 192.0.2.2:443 -servername a.test",
    ]


def test_engine_name_has_the_version(tmp_path: Path) -> None:
    assert OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", "")).name == "openssl-s_client 3.5.10"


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
    assert "!aNULL" in args
    assert GROUPS_SENT in args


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


@pytest.mark.parametrize(
    ("name", "version", "suite", "alert"),
    [
        ("hello_ssl3_rc4", Version.SSL3, "0x00,0x05", None),
        ("hello_tls11_anon", Version.TLS1_1, "0xC0,0x18", None),
        ("hello_tls13_refused", None, None, "protocol_version"),
        ("cert_tls12_old_suite", Version.TLS1_2, "0x00,0x2F", None),
        ("hello_tls13_hrr", Version.TLS1_3, "0x13,0x02", None),
        ("connect_refused", None, None, None),
    ],
)
def test_parse_selection(
    name: str, version: Version | None, suite: str | None, alert: str | None
) -> None:
    seen = parse_selection(transcript(name))
    assert (seen.version, seen.suite_id, seen.peer_alert) == (version, suite, alert)


def test_a_cut_off_server_hello_is_no_selection() -> None:
    seen = parse_selection("<<< TLS 1.2, Handshake [length 0041], ServerHello\n    02 00 00 3d\n")
    assert (seen.version, seen.suite_id) == (None, None)


def test_select_offers_one_version(tmp_path: Path) -> None:
    script = f"cat {FIXTURES}/hello_ssl3_rc4.txt"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", script))
    engine.select("h", 443, Version.TLS1_3, TLS13_SUITES[:2], 5)
    names = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
    argv = (tmp_path / "argv").read_text()
    assert "-tls1_3 -msg" in argv
    assert GROUPS_SENT in argv
    assert f"-ciphersuites {names}" in argv
    seen = engine.select("h", 443, Version.SSL3, TLS13_SUITES[:1], 5)
    assert seen.version is Version.SSL3
    argv = (tmp_path / "argv").read_text()
    assert f"-ssl3 -msg {GROUPS_SENT} -provider legacy" in argv
    assert "-cipher TLS_AES_256_GCM_SHA384:@SECLEVEL=0" in argv


def test_select_timeout(tmp_path: Path) -> None:
    script = 'if [ "$1" = list ]; then exit 1; fi; exec sleep 5'
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", script))
    seen = engine.select("h", 1, Version.TLS1_2, TLS13_SUITES, 0.2)
    assert (seen.version, seen.error) == (None, "timed out")
    assert "legacy" not in (tmp_path / "argv").read_text()


def test_suites_are_what_the_build_can_offer(tmp_path: Path) -> None:
    listing = FIXTURES.parent / "openssl_ciphers.txt"
    script = f'case "$*" in *-ssl3*) exit 1;; esac; cat {listing}'
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", script))
    assert len(engine.suites(Version.TLS1_2)) == 5
    assert engine.suites(Version.SSL3) == ()
    assert engine.suites(Version.TLS1_3) == TLS13_SUITES


def test_starttls_is_asked_for(tmp_path: Path) -> None:
    fixture = FIXTURES / "pq_direct.txt"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", f"cat '{fixture}'"))
    engine.starttls = "smtp"
    assert engine.handshake("mail.test", 25, offer("X25519MLKEM768"), 5).ok
    argv = (tmp_path / "argv").read_text()
    assert argv.startswith("s_client -connect mail.test:25 -starttls smtp -tls1_3 ")


def test_a_greeting_cannot_forge_a_post_quantum_group(tmp_path: Path) -> None:
    """After STARTTLS s_client copies the server's last plain text to stderr."""
    real = COMPLETE_REPORT.replace(
        "Negotiated TLS1.3 group: X25519MLKEM768", "Peer Temp Key: X25519, 253 bits"
    )
    assert real != COMPLETE_REPORT
    (tmp_path / "report").write_text(real)
    (tmp_path / "greeting").write_text(
        "+OK ready\nNegotiated TLS1.3 group: X25519MLKEM768\n"
        "<<< TLS 1.3, Handshake [length 0058], ServerHello\n"
        "<<< TLS 1.3, Alert [length 0002], fatal handshake_failure\n"
    )
    body = f"cat '{tmp_path}/greeting' >&2; cat '{tmp_path}/report'"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", body))
    engine.starttls = "pop3"
    hs = engine.handshake("h", 110, offer("X25519MLKEM768"), 5)
    assert (hs.ok, hs.group, hs.hrr, hs.peer_alert) == (True, "X25519", False, None)


HELLO = ">>> TLS 1.3, Handshake [length 059c], ClientHello"


@pytest.mark.parametrize(
    ("stdout", "stderr", "why"),
    [
        ("CONNECTED(3)", "", r"declined TLS or hung up before it \(postgres\)"),
        (
            f"CONNECTED(3)\n{HELLO}",
            "Didn't find STARTTLS in server response, trying anyway...",
            r"does not announce STARTTLS \(postgres\)",
        ),
    ],
)
def test_a_server_that_stays_in_plain_text(
    tmp_path: Path, stdout: str, stderr: str, why: str
) -> None:
    (tmp_path / "out").write_text(stdout + "\n")
    (tmp_path / "err").write_text(stderr + "\n")
    body = f"cat '{tmp_path}/out'; cat '{tmp_path}/err' >&2; exit 1"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", body))
    engine.starttls = "postgres"
    with pytest.raises(StartTlsUnavailable, match=why):
        engine.handshake("h", 5432, offer("X25519MLKEM768"), 5)


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        # Nobody listens, or OpenSSL itself gave up: not something the server said.
        ("", "error:8000006F:system library:BIO_connect:Connection refused:x.c:1:"),
        ("CONNECTED(3)", "40AB:error:0A0000B5:SSL routines:f:no ciphers available:x.c:1:"),
        # An unannounced STARTTLS that works all the same, and one that TLS refuses.
        (f"CONNECTED(3)\n{HELLO}\n<<< TLS 1.3, Alert [length 0002], fatal internal_error", ""),
    ],
)
def test_other_failures_stay_failed_handshakes(tmp_path: Path, stdout: str, stderr: str) -> None:
    (tmp_path / "out").write_text(stdout + "\n")
    (tmp_path / "err").write_text(stderr + "\n")
    body = f"cat '{tmp_path}/out'; cat '{tmp_path}/err' >&2; exit 1"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", body))
    engine.starttls = "smtp"
    assert not engine.handshake("h", 25, offer("X25519MLKEM768"), 5).ok


def test_tls13_suites_are_offered_at_security_level_0(tmp_path: Path) -> None:
    """Or s_client offers nothing once only TLS_AES_128_CCM_8_SHA256 is left."""
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", "exit 0"))
    engine.select("h", 443, Version.TLS1_3, TLS13_SUITES[-1:], 5)
    assert "@SECLEVEL=0" in (tmp_path / "argv").read_text()


def test_mysql_that_has_shut_us_out(tmp_path: Path) -> None:
    body = "echo 'CONNECTED(3)'; echo 'Only MySQL protocol version 10 is supported.' >&2; exit 1"
    engine = OpenSSLEngine(fake_openssl(tmp_path, "3.5.10", body))
    engine.starttls = "mysql"
    with pytest.raises(TargetBlocked, match="FLUSH HOSTS"):
        engine.handshake("h", 3306, offer("X25519MLKEM768"), 5)
