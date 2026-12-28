"""How a TLS 1.3 server treats malformed hybrid ML-KEM key shares.

Pure model, no I/O: names the probes of tlsfuzzer's ``test-tls13-mlkem.py``,
reads its output and judges it. tlsfuzzer passes a probe only if the server
sends exactly a fatal ``illegal_parameter`` alert. That mixes two different
things, so its result is split here:

- the server went on with the handshake: the check is missing, a failure;
- the server refused in another way (other alert, plain close, a new
  HelloRetryRequest): the key was not used, only the answer is off, a remark.
"""

import re
from collections.abc import Iterable, Mapping
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, JsonValue

# IANA group name -> name of the same group in tlsfuzzer probes.
GROUPS: dict[str, str] = {
    "X25519MLKEM768": "x25519mlkem768",
    "SecP256r1MLKEM768": "secp256r1mlkem768",
    "SecP384r1MLKEM1024": "secp384r1mlkem1024",
}


class Reaction(StrEnum):
    REJECTED = "rejected"  # fatal illegal_parameter, as RFC 8446 asks
    OTHER_ALERT = "other_alert"
    CLOSED = "closed"
    RETRIED = "retried"
    ACCEPTED = "accepted"  # ServerHello: the malformed share was used
    UNCLEAR = "unclear"  # timeout, missing probe or anything not recognised


class Part(StrEnum):
    """What a probe breaks in the key share."""

    PQ = "pq"  # ML-KEM coefficient >= q: FIPS 203, 7.2 modulus check
    CLASSICAL = "classical"  # P-256/P-384 point off the curve, all-zero X25519
    LENGTH = "length"  # one byte short or one byte long
    POINT_FORMAT = "point_format"  # valid point, encoding TLS 1.3 forbids


_COMMON: dict[str, Part] = {
    "malformed classical part": Part.CLASSICAL,
    **{f"malformed pqc part, variable {i}": Part.PQ for i in range(4)},
    "truncated key share": Part.LENGTH,
    "padded key share": Part.LENGTH,
}
_NIST: dict[str, Part] = {
    f"invalid ECDH point format: {f}": Part.POINT_FORMAT for f in ("compressed", "hybrid", "raw")
}

_PROBE = re.compile(r"^(\S.*) \.\.\.$")
_EXCEPTION = re.compile(r"^(?:\w+\.)*\w*(?:[Ee]rror|Exception|Alert|timeout)\w*(?:: .*)?$")
_RECEIVED = re.compile(r'does not match received "([^"]+)"$')

_ENDINGS: dict[str, Reaction] = {
    "Unexpected message from peer: Handshake(server_hello)": Reaction.ACCEPTED,
    "Handshake(server_hello, hello_retry_request)": Reaction.RETRIED,
    "Unexpected closure from peer": Reaction.CLOSED,
}


def probes(group: str) -> dict[str, Part]:
    """Short probe name -> broken part, for one group."""
    return _COMMON if group == "X25519MLKEM768" else _COMMON | _NIST


def control_name(group: str) -> str:
    return f"{GROUPS[group]}: basic connection"


def probe_names(group: str) -> dict[str, str]:
    """Name tlsfuzzer uses -> short probe name."""
    return {f"{GROUPS[group]}: {p}": p for p in probes(group)}


def parse_output(output: str) -> dict[str, str | None]:
    """Probe name -> None if it passed, else the last error line it printed."""
    results: dict[str, str | None] = {}
    name: str | None = None
    for line in output.splitlines():
        if m := _PROBE.match(line):
            name = m[1]
            results[name] = "no result"
        elif name is not None:
            if line == "OK":
                results[name] = None
                name = None
            elif line.startswith("Test end"):
                break
            elif _EXCEPTION.match(line):
                results[name] = line
    return results


def react(error: str | None) -> tuple[Reaction, str | None]:
    """What the server did, with the alert name if it sent another one."""
    if error is None:
        return Reaction.REJECTED, None
    for ending, reaction in _ENDINGS.items():
        if error.endswith(ending):
            return reaction, None
    if m := _RECEIVED.search(error):
        return Reaction.OTHER_ALERT, m[1]
    if error.endswith("Alert level 1 != 2"):
        return Reaction.OTHER_ALERT, "illegal_parameter as a warning"
    return Reaction.UNCLEAR, error


class KeyShareScan(BaseModel):
    """One group on one server: the reaction to every malformed share."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    group: str
    reactions: dict[str, Reaction] = Field(
        description="Probe to what the server did. accepted: it used the malformed share."
    )
    details: dict[str, str] = Field(
        description="Probe to the alert or error, where the reaction does not say it."
    )
    alive_after: bool = Field(description="A normal handshake worked after the probes too.")

    @classmethod
    def build(
        cls, group: str, results: Mapping[str, str | None], alive_after: bool
    ) -> "KeyShareScan":
        reactions: dict[str, Reaction] = {}
        details: dict[str, str] = {}
        for full, short in probe_names(group).items():
            reaction, detail = react(results.get(full, "probe did not run"))
            reactions[short] = reaction
            if detail is not None:
                details[short] = detail
        return cls(group=group, reactions=reactions, details=details, alive_after=alive_after)

    def with_reaction(self, *wanted: Reaction) -> list[str]:
        return [p for p, r in self.reactions.items() if r in wanted]

    def accepted(self, *parts: Part) -> list[str]:
        kinds = probes(self.group)
        return [p for p in self.with_reaction(Reaction.ACCEPTED) if kinds[p] in parts]

    @property
    def missing_checks(self) -> list[Part]:
        """Parts the server uses unchecked. A valid point in a forbidden format is not one."""
        return [p for p in (Part.PQ, Part.CLASSICAL, Part.LENGTH) if self.accepted(p)]

    @property
    def conclusive(self) -> bool:
        """Every probe got a clear answer from a server that was still working."""
        return self.alive_after and not self.with_reaction(Reaction.UNCLEAR)

    def remarks(self) -> list[str]:
        """Behaviour that breaks the RFC but does not use a bad key."""
        out = []
        if formats := self.accepted(Part.POINT_FORMAT):
            names = ", ".join(p.rpartition(": ")[2] for p in formats)
            out.append(f"accepts forbidden point format ({names})")
        others = self.with_reaction(Reaction.OTHER_ALERT)
        if others:
            alerts = ", ".join(sorted({self.details[p] for p in others}))
            out.append(f"{len(others)} refused with {alerts} instead of illegal_parameter")
        if closed := self.with_reaction(Reaction.CLOSED):
            out.append(f"{len(closed)} refused by closing without an alert")
        if retried := self.with_reaction(Reaction.RETRIED):
            out.append(f"{len(retried)} answered with HelloRetryRequest")
        return out

    def data(self) -> dict[str, JsonValue]:
        return {
            "group": self.group,
            # The control handshake with this group completed.
            "ok": True,
            "reactions": {p: r.value for p, r in self.reactions.items()},
            "details": dict(self.details),
            "alive_after": self.alive_after,
        }

    @classmethod
    def from_data(cls, data: Mapping[str, JsonValue]) -> "KeyShareScan":
        return cls.model_validate({k: v for k, v in data.items() if k != "ok"})


def digest(scan: KeyShareScan) -> str:
    """One stable line per group, for ground truth."""
    count = {r: len(scan.with_reaction(r)) for r in Reaction}
    line = " ".join(f"{r.value}={n}" for r, n in count.items() if n)
    missing = ",".join(p.value for p in scan.missing_checks) or "none"
    alive = "" if scan.alive_after else " dead_after"
    return f"{line} missing={missing}{alive}"


def alive(results: Mapping[str, str | None], groups: Iterable[str]) -> dict[str, str | None]:
    """Group -> None if its control handshake completed, else why not."""
    return {g: results.get(control_name(g), "probe did not run") for g in groups}
