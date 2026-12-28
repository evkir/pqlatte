"""OpenSSL ``s_client`` as a TLS handshake engine.

Needs OpenSSL 3.5 or newer (first release with ML-KEM groups). The binary is
taken from ``$PQLATTE_OPENSSL`` or, failing that, ``openssl`` on ``PATH``.
"""

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from functools import cached_property
from typing import Protocol

from pqlatte.engines import EngineUnavailable, NetworkEngine, StartTlsUnavailable, TargetBlocked
from pqlatte.tls import GROUPS, Offer
from pqlatte.tls_suites import TLS13_SUITES, Suite, Version, parse_suites

ENV_BINARY = "PQLATTE_OPENSSL"
MIN_VERSION = (3, 5, 0)

_CONNECTED = re.compile(r"^CONNECTED\(", re.MULTILINE)
_VERSION = re.compile(r"^OpenSSL (\d+)\.(\d+)\.(\d+)\b")
_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)$", re.MULTILINE)
# "X25519, 253 bits" or, for NIST curves, "ECDH, secp384r1, 384 bits".
_TEMP_KEY = re.compile(r"^(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\s]+)", re.MULTILINE)
# TLS 1.3 has no finite-field groups but RFC 7919's, which s_client names by size only.
_FFDHE = re.compile(r"^(?:Peer|Server) Temp Key: DH, (\d+) bits$", re.MULTILINE)
_SERVER_HELLO = re.compile(r"^<<< .*, ServerHello$", re.MULTILINE)
_PEER_ALERT = re.compile(r"^<<< .*Alert \[length [0-9a-f]+\], fatal (\S+)$", re.MULTILINE)
_COMPLETED = re.compile(r"^New, TLSv1\.3, Cipher is \S+$", re.MULTILINE)
# "New, SSLv3, Cipher is AES128-SHA" names the version the suite dates from, not
# the one in use; that is in the "Protocol: TLSv1.2" line.
_COMPLETED_ANY = re.compile(r"^New, \S+, Cipher is (?!\(NONE\))\S+$", re.MULTILINE)
_PROTOCOL = re.compile(r"^Protocol: (TLSv1(?:\.\d)?|SSLv3)$", re.MULTILINE)
_VERSION_NAME = {"TLSv1": "TLSv1.0"}
_SIGNATURE_TYPE = re.compile(r"^Peer signature type: (\S+)$", re.MULTILINE)
_PEM = re.compile(
    r"^-----BEGIN CERTIFICATE-----\n.*?^-----END CERTIFICATE-----$", re.MULTILINE | re.DOTALL
)
# s_client ends its report on the handshake with "Verify return code" and, after some
# session fields, "---". What follows on stdout was sent by the server.
_REPORT = re.compile(r"\A.*?^ *Verify return code: [^\n]*\n.*?^---\n", re.MULTILINE | re.DOTALL)
_HELLO_BYTES = re.compile(r"^<<< .*, ServerHello\n((?: {4}[0-9a-f ]+\n)+)", re.MULTILINE)
_ERROR = re.compile(r"^[0-9A-F]+:error:[0-9A-F]+:[^:]*:[^:]*:([^:]+):", re.MULTILINE)
# The server hung up where its answer should have been.
_EOF = "unexpected eof while reading"
_ERROR_LINE = re.compile(r"^(?:[0-9A-F]+:)?error:[0-9A-F]+:.*$", re.MULTILINE)
_CLIENT_HELLO = re.compile(r"^>>> .*, ClientHello$", re.MULTILINE)
# s_client goes on after this, and talks TLS to a server that waits for a command.
_NOT_ANNOUNCED = re.compile(r"^Didn't find STARTTLS in server response", re.MULTILINE)
# An error packet, such as "Host '...' is blocked", in place of the greeting.
_NO_GREETING = re.compile(r"^(?:MySQL packet |Only MySQL protocol version 10 )", re.MULTILINE)


@dataclass(frozen=True)
class Handshake:
    """What one ``s_client`` run saw."""

    ok: bool
    group: str | None
    hrr: bool
    # Fatal alert sent by the server, e.g. "handshake_failure"; None if the
    # server never answered with one (connect error, timeout, success).
    peer_alert: str | None
    transcript: str
    # The server closed the connection in place of a ServerHello, without an alert.
    # Not a refusal by itself: one that is overloaded or gone does the same.
    closed: bool = False


@dataclass(frozen=True)
class PeerCertificates:
    """The chain a server sent, and whether it proved it holds the key."""

    ok: bool  # the handshake completed, so the server's signature was good
    version: str | None  # e.g. "TLSv1.3"
    signature_scheme: str | None  # what the server signed the handshake with
    pems: tuple[str, ...]
    peer_alert: str | None
    error: str | None  # the client's own complaint, if any


@dataclass(frozen=True)
class Selection:
    """The version and suite in a ServerHello, or why there was none.

    Read from the ServerHello itself, so a handshake that fails later (client
    certificate required, odd DH group) still shows what the server chose.
    """

    version: Version | None
    suite_id: str | None  # as in Suite.id
    peer_alert: str | None
    error: str | None

    @property
    def closed(self) -> bool:
        """As in Handshake."""
        return self.version is None and self.peer_alert is None and self.error == _EOF


class SuiteEngine(NetworkEngine, Protocol):
    def suites(self, version: Version) -> tuple[Suite, ...]: ...

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection: ...


class CertificateEngine(NetworkEngine, Protocol):
    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates: ...


class TlsEngine(NetworkEngine, Protocol):
    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake: ...


def parse_version(text: str) -> tuple[int, int, int]:
    m = _VERSION.match(text.strip())
    if m is None:
        raise EngineUnavailable(f"not an OpenSSL version string: {text.strip()!r}")
    return int(m[1]), int(m[2]), int(m[3])


def without_peer_data(stdout: str) -> str:
    """Cut what the server sent after the handshake, which could imitate s_client."""
    report = _REPORT.match(stdout)
    return report[0] if report else stdout


def _require_tls(protocol: str, stdout: str, stderr: str) -> None:
    """Raise if a server that s_client reached did not switch to TLS."""
    if not _CONNECTED.search(stdout) or _COMPLETED_ANY.search(stdout):
        return
    if protocol == "mysql" and _NO_GREETING.search(stderr):
        raise TargetBlocked(
            "no MySQL greeting: the server may have shut out this address after too many"
            " broken connections (FLUSH HOSTS ends that)"
        )
    if _NOT_ANNOUNCED.search(stderr) and not _SERVER_HELLO.search(stdout):
        raise StartTlsUnavailable(f"the server does not announce STARTTLS ({protocol})")
    if not _CLIENT_HELLO.search(stdout) and not _ERROR_LINE.search(stderr):
        raise StartTlsUnavailable(f"the server declined TLS or hung up before it ({protocol})")


def parse_s_client(output: str) -> Handshake:
    """Parse ``s_client -msg`` output. Pure, so it is tested on saved transcripts."""
    ok = _COMPLETED.search(output) is not None
    # 3.5 prints the negotiated group; older builds only the peer's temp key.
    found = (m[1] for rx in (_GROUP, _TEMP_KEY) if (m := rx.search(output)) is not None)
    group = next((g for g in found if g != "<NULL>"), None)
    if group == "DH" and (size := _FFDHE.search(output)):
        group = f"ffdhe{size[1]}"
    # A HelloRetryRequest is a ServerHello on the wire, so -msg logs two.
    hellos = len(_SERVER_HELLO.findall(output))
    alert = _PEER_ALERT.search(output)
    error = _ERROR.search(output)
    return Handshake(
        ok=ok,
        group=group if ok else None,
        hrr=hellos >= 2,
        peer_alert=alert[1] if alert else None,
        transcript=output,
        closed=not hellos and alert is None and error is not None and error[1] == _EOF,
    )


def parse_certificates(output: str) -> PeerCertificates:
    """Parse ``s_client -showcerts -msg`` output."""
    completed = _COMPLETED_ANY.search(output) is not None
    protocol = _PROTOCOL.search(output)
    scheme = _SIGNATURE_TYPE.search(output)
    alert = _PEER_ALERT.search(output)
    error = _ERROR.search(output)
    return PeerCertificates(
        ok=completed,
        version=_VERSION_NAME.get(protocol[1], protocol[1]) if completed and protocol else None,
        signature_scheme=scheme[1] if scheme else None,
        pems=tuple(_PEM.findall(output)) if completed else (),
        peer_alert=alert[1] if alert else None,
        error=error[1] if error else None,
    )


_WIRE_VERSION = {
    0x0300: Version.SSL3,
    0x0301: Version.TLS1_0,
    0x0302: Version.TLS1_1,
    0x0303: Version.TLS1_2,
}


def parse_selection(output: str) -> Selection:
    """Parse the ServerHello out of ``s_client -msg`` output."""
    alert = _PEER_ALERT.search(output)
    error = _ERROR.search(output)
    version = suite_id = None
    hello = _HELLO_BYTES.search(output)
    # type (1), length (3), version (2), random (32), session id length (1)
    raw = bytes.fromhex(hello[1]) if hello else b""
    if len(raw) > 38 and len(raw) >= 41 + raw[38]:
        suite = raw[39 + raw[38] :][:2]
        version = _WIRE_VERSION.get(int.from_bytes(raw[4:6]))
        # TLS 1.3 keeps the 1.2 number here; its suites are its own.
        if suite[0] == 0x13:
            version = Version.TLS1_3
        suite_id = f"0x{suite[0]:02X},0x{suite[1]:02X}"
    return Selection(
        version=version,
        suite_id=suite_id,
        peer_alert=alert[1] if alert else None,
        error=error[1] if error else None,
    )


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def groups_arg(offer: Offer) -> str:
    """The ``-groups`` value; ``*`` marks the groups that get a key share."""
    return ":".join(f"*{g}" if g in offer.key_shares else g for g in offer.groups)


_FLAG = {
    Version.SSL3: "-ssl3",
    Version.TLS1_0: "-tls1",
    Version.TLS1_1: "-tls1_1",
    Version.TLS1_2: "-tls1_2",
    Version.TLS1_3: "-tls1_3",
}
# s_client offers eight groups by default. A server that takes none of them, say
# SecP384r1MLKEM1024 alone, would look as if it lacked the version or the certificate
# in question. Key shares as by default; the last three are brainpool up to TLS 1.2.
_ALL_GROUPS = [
    "-groups",
    ":".join(
        [
            groups_arg(Offer(GROUPS, ("X25519MLKEM768", "X25519"))),
            *(f"brainpoolP{n}r1" for n in (256, 384, 512)),
        ]
    ),
]
_EVERYTHING = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"


class OpenSSLEngine:
    def __init__(self, binary: str | None = None) -> None:
        self.addresses: tuple[str, ...] = ()
        self.starttls: str | None = None
        path = binary or os.environ.get(ENV_BINARY) or shutil.which("openssl")
        if not path or not os.access(path, os.X_OK):
            raise EngineUnavailable(f"openssl not found (set {ENV_BINARY})")
        self.binary = path
        out = self._run(["version"], timeout_s=10).stdout
        self.version = parse_version(out)
        have = ".".join(map(str, self.version))
        self.name = f"openssl-s_client {have}"
        if self.version < MIN_VERSION:
            raise EngineUnavailable(f"OpenSSL {have} has no ML-KEM; need 3.5+ (set {ENV_BINARY})")

    def _run(self, args: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [self.binary, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",  # a server can send any bytes
            timeout=timeout_s,
            check=False,
        )

    def _connect(self, host: str, port: int, args: list[str], timeout_s: float) -> str:
        """What s_client says about one connection. Raises TimeoutExpired.

        ``args`` must have -msg. Of stderr only OpenSSL's errors are kept: after
        STARTTLS s_client writes the server's greeting there, any text it likes.
        """
        ask = ["-starttls", self.starttls] if self.starttls else []
        deadline = time.monotonic() + timeout_s
        output = ""
        for where in self.addresses or (host,):
            # s_client sends SNI by itself only if it is given the name to connect to.
            sni = ["-servername", host.removesuffix(".")] if self.addresses else []
            command = ["s_client", "-connect", _host_port(where, port), *ask, *sni, *args]
            proc = self._run(command, timeout_s=max(0.001, deadline - time.monotonic()))
            report = without_peer_data(proc.stdout)
            if self.starttls:
                _require_tls(self.starttls, report, proc.stderr)
            errors = "\n".join(_ERROR_LINE.findall(proc.stderr))
            output = f"{report}\n{errors}\n" if errors else report
            if _CONNECTED.search(output):
                break
        return output

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        args = ["-tls1_3", "-groups", groups_arg(offer), "-msg"]
        try:
            output = self._connect(host, port, args, timeout_s)
        except subprocess.TimeoutExpired:
            return Handshake(ok=False, group=None, hrr=False, peer_alert=None, transcript="")
        return parse_s_client(output)

    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates:
        """Ask for a certificate that can sign with one of ``sigalgs``.

        Security level 0, so a weak chain is shown and not hidden behind a
        client error. No anonymous suites: a server that takes one sends no
        certificate. s_client does not stop at a chain it cannot verify, and
        it sends SNI for host names.
        """
        args = ["-showcerts", "-msg", *_ALL_GROUPS]
        args += ["-cipher", "ALL:!aNULL:@SECLEVEL=0", "-sigalgs", ":".join(sigalgs)]
        try:
            output = self._connect(host, port, args, timeout_s)
        except subprocess.TimeoutExpired:
            return PeerCertificates(False, None, None, (), None, "timed out")
        return parse_certificates(output)

    @cached_property
    def _providers(self) -> list[str]:
        """RC4 lives in the legacy provider, which some builds do not have."""
        args = ["-provider", "legacy", "-provider", "default"]
        known = self._run(["list", "-providers", *args], timeout_s=10)
        return args if known.returncode == 0 else []

    def suites(self, version: Version) -> tuple[Suite, ...]:
        """Every suite this build can offer in ``version``; none if it lacks the version."""
        if version is Version.TLS1_3:
            return TLS13_SUITES
        args = ["ciphers", "-V", "-s", _FLAG[version], *self._providers, _EVERYTHING]
        proc = self._run(args, timeout_s=10)
        return parse_suites(proc.stdout) if proc.returncode == 0 else ()

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection:
        """Offer ``suites`` in ``version`` alone and see which one the server takes."""
        names = ":".join(s.name for s in suites)
        args = [_FLAG[version], "-msg", *_ALL_GROUPS, *self._providers]
        if version is Version.TLS1_3:
            # The level is part of -cipher only, and CCM_8 with its short tag needs 0.
            args += ["-ciphersuites", names, "-cipher", "ALL:@SECLEVEL=0"]
        else:
            args += ["-cipher", f"{names}:@SECLEVEL=0"]
        try:
            output = self._connect(host, port, args, timeout_s)
        except subprocess.TimeoutExpired:
            return Selection(None, None, None, "timed out")
        return parse_selection(output)
