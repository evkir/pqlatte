"""OpenSSL ``s_client`` as a TLS handshake engine.

Needs OpenSSL 3.5 or newer (first release with ML-KEM groups). The binary is
taken from ``$PQLATTE_OPENSSL`` or, failing that, ``openssl`` on ``PATH``.
"""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol

from pqlatte.engines import EngineUnavailable
from pqlatte.tls import Offer

ENV_BINARY = "PQLATTE_OPENSSL"
MIN_VERSION = (3, 5, 0)

_VERSION = re.compile(r"^OpenSSL (\d+)\.(\d+)\.(\d+)\b")
_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)$", re.MULTILINE)
# "X25519, 253 bits" or, for NIST curves, "ECDH, secp384r1, 384 bits".
_TEMP_KEY = re.compile(r"^(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\s]+)", re.MULTILINE)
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
_ERROR = re.compile(r"^[0-9A-F]+:error:[0-9A-F]+:[^:]*:[^:]*:([^:]+):", re.MULTILINE)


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


@dataclass(frozen=True)
class PeerCertificates:
    """The chain a server sent, and whether it proved it holds the key."""

    ok: bool  # the handshake completed, so the server's signature was good
    version: str | None  # e.g. "TLSv1.3"
    signature_scheme: str | None  # what the server signed the handshake with
    pems: tuple[str, ...]
    peer_alert: str | None
    error: str | None  # the client's own complaint, if any


class CertificateEngine(Protocol):
    name: str

    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates: ...


class TlsEngine(Protocol):
    name: str

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake: ...


def parse_version(text: str) -> tuple[int, int, int]:
    m = _VERSION.match(text.strip())
    if m is None:
        raise EngineUnavailable(f"not an OpenSSL version string: {text.strip()!r}")
    return int(m[1]), int(m[2]), int(m[3])


def parse_s_client(output: str) -> Handshake:
    """Parse ``s_client -msg`` output. Pure, so it is tested on saved transcripts."""
    ok = _COMPLETED.search(output) is not None
    # 3.5 prints the negotiated group; older builds only the peer's temp key.
    found = (m[1] for rx in (_GROUP, _TEMP_KEY) if (m := rx.search(output)) is not None)
    group = next((g for g in found if g != "<NULL>"), None)
    # A HelloRetryRequest is a ServerHello on the wire, so -msg logs two.
    hrr = len(_SERVER_HELLO.findall(output)) >= 2
    alert = _PEER_ALERT.search(output)
    return Handshake(
        ok=ok,
        group=group if ok else None,
        hrr=hrr,
        peer_alert=alert[1] if alert else None,
        transcript=output,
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


def _host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def groups_arg(offer: Offer) -> str:
    """The ``-groups`` value; ``*`` marks the groups that get a key share."""
    return ":".join(f"*{g}" if g in offer.key_shares else g for g in offer.groups)


class OpenSSLEngine:
    name = "openssl-s_client"

    def __init__(self, binary: str | None = None) -> None:
        path = binary or os.environ.get(ENV_BINARY) or shutil.which("openssl")
        if not path or not os.access(path, os.X_OK):
            raise EngineUnavailable(f"openssl not found (set {ENV_BINARY})")
        self.binary = path
        out = self._run(["version"], timeout_s=10).stdout
        self.version = parse_version(out)
        if self.version < MIN_VERSION:
            have = ".".join(map(str, self.version))
            raise EngineUnavailable(f"OpenSSL {have} has no ML-KEM; need 3.5+ (set {ENV_BINARY})")

    def _run(self, args: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [self.binary, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        args = ["s_client", "-connect", _host_port(host, port), "-tls1_3"]
        args += ["-groups", groups_arg(offer), "-msg"]
        try:
            proc = self._run(args, timeout_s=timeout_s)
        except subprocess.TimeoutExpired:
            return Handshake(ok=False, group=None, hrr=False, peer_alert=None, transcript="")
        return parse_s_client(proc.stdout + proc.stderr)

    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates:
        """Ask for a certificate that can sign with one of ``sigalgs``.

        Security level 0, so a weak chain is shown and not hidden behind a
        client error. s_client does not stop at a chain it cannot verify, and
        it sends SNI for host names.
        """
        args = ["s_client", "-connect", _host_port(host, port), "-showcerts", "-msg"]
        args += ["-cipher", "ALL:@SECLEVEL=0", "-sigalgs", ":".join(sigalgs)]
        try:
            proc = self._run(args, timeout_s=timeout_s)
        except subprocess.TimeoutExpired:
            return PeerCertificates(False, None, None, (), None, "timed out")
        return parse_certificates(proc.stdout + proc.stderr)
