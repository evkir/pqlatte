"""Engines: wrappers around external tools that do the actual protocol work.

Packs talk to engines through small typed interfaces, so a test can inject a
fake and a real run can swap OpenSSL for another implementation.
"""

from typing import Protocol


class EngineUnavailable(RuntimeError):
    """The engine's binary is missing or too old to do the job."""


class TargetBlocked(RuntimeError):
    """The target refuses this address for now, so its silence says nothing."""


class StartTlsUnavailable(RuntimeError):
    """The server did not switch to TLS, so there is no handshake to judge."""


class NetworkEngine(Protocol):
    """What every engine that connects to a target has."""

    name: str
    # Where to connect, in this order until one answers. Empty: wherever the
    # host's name points. The host still goes into SNI.
    addresses: tuple[str, ...]
    # The protocol to ask for TLS in, see pqlatte.targets; None: TLS from the start.
    starttls: str | None
