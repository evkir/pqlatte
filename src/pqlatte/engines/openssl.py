"""OpenSSL ``s_client`` as a TLS 1.3 handshake engine.

Parsing lives apart from execution so it can be tested on saved transcripts.
"""

import re
from dataclasses import dataclass
from typing import Protocol

from pqlatte.engines import EngineUnavailable

_VERSION = re.compile(r"^OpenSSL (\d+)\.(\d+)\.(\d+)\b")
_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)$", re.MULTILINE)
_TEMP_KEY = re.compile(r"^(?:Peer|Server) Temp Key: ([^,\s]+)", re.MULTILINE)
_SERVER_HELLO = re.compile(r"^<<< .*, ServerHello$", re.MULTILINE)
_PEER_ALERT = re.compile(r"^<<< .*Alert \[length [0-9a-f]+\], fatal (\S+)$", re.MULTILINE)
_COMPLETED = re.compile(r"^New, TLSv1\.3, Cipher is \S+$", re.MULTILINE)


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


class TlsEngine(Protocol):
    name: str

    def handshake(
        self, host: str, port: int, groups: tuple[str, ...], timeout_s: float
    ) -> Handshake: ...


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
