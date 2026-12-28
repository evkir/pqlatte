"""TLS 1.3 handshake observations and their verdicts.

An observation is what one peer profile saw in one handshake: whether it
completed, which group (or, for SSH, key exchange) was selected and whether
the server sent a HelloRetryRequest. Classification turns one observation into a Finding,
using a separate forced probe (PQ as the only offered group) to tell
SUPPORTED apart from ABSENT.
"""

import re
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from pqlatte.evidence import Evidence, EvidenceKind, Finding
from pqlatte.verdict import Verdict

# Hybrid and pure ML-KEM groups as named by OpenSSL 3.5+.
PQ_GROUPS = frozenset(
    {
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
    }
)
# Every group OpenSSL 3.5 can offer in TLS 1.3.
GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
    "X25519",
    "secp256r1",
    "X448",
    "secp384r1",
    "secp521r1",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
)
# s_client reports a group by the name of its curve.
_SAME_GROUP = {"prime256v1": "secp256r1"} | {
    f"brainpoolP{n}r1": f"brainpoolP{n}r1tls13" for n in (256, 384, 512)
}


def canonical(group: str) -> str:
    """The name to offer for the group that s_client says it got."""
    return _SAME_GROUP.get(group, group)


# Fatal alerts that say the server found no group, suite or version to its liking,
# rather than that something broke. Java says unexpected_message if it has none of the
# client's TLS 1.3 groups.
REFUSALS = frozenset(
    {"handshake_failure", "insufficient_security", "protocol_version", "unexpected_message"}
)


@dataclass(frozen=True)
class Offer:
    """The key-exchange part of a ClientHello.

    ``groups`` is supported_groups in order; ``key_shares`` are the groups the
    client also sends a key for. Which keys are sent matters as much as the
    order: a server that finds an acceptable share rarely asks for another.
    """

    groups: tuple[str, ...]
    key_shares: tuple[str, ...]

    def __post_init__(self) -> None:
        # RFC 8446, 4.2.8: shares follow the supported_groups order, no repeats.
        if self.key_shares != tuple(g for g in self.groups if g in self.key_shares):
            raise ValueError("key_shares must be a subset of groups, in the same order")
        if not self.key_shares:
            raise ValueError("at least one key share is required")


def offer(*groups: str) -> Offer:
    """An offer that sends a key for its first group only."""
    return Offer(groups, groups[:1])


_PROBE_LINE = re.compile(r"^ok=(?P<ok>[01]) group=(?P<group>\S+) hrr=(?P<hrr>[01])$")


class Observation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    peer_profile: str = Field(min_length=1)
    offered: tuple[str, ...] = Field(min_length=1)
    # Groups the client sent a key for; empty when the protocol has none (SSH).
    key_shares: tuple[str, ...] = ()
    ok: bool
    group: str | None = None
    hrr: bool = False
    # Fatal alert of the server that ended the handshake, if it sent one.
    alert: str | None = None
    engine: str = "openssl-s_client"
    # Names that count as post-quantum for this protocol (TLS groups by default;
    # pqlatte.ssh passes its KEX names).
    pq_names: frozenset[str] = PQ_GROUPS

    @property
    def offers_pq(self) -> bool:
        return any(g in self.pq_names for g in self.offered)

    @property
    def pq_selected(self) -> bool:
        return self.ok and self.group in self.pq_names

    @property
    def refused(self) -> bool:
        return not self.ok and self.alert in REFUSALS


def parse_probe(line: str, peer_profile: str, offered: tuple[str, ...]) -> Observation:
    """Parse one ``ok=<0|1> group=<name|-> hrr=<0|1>`` line from the lab probe."""
    m = _PROBE_LINE.fullmatch(line.strip())
    if m is None:
        raise ValueError(f"unparseable probe output: {line!r}")
    group = m["group"]
    return Observation(
        peer_profile=peer_profile,
        offered=offered,
        ok=m["ok"] == "1",
        group=None if group == "-" else group,
        hrr=m["hrr"] == "1",
    )


def classify(
    target: str,
    obs: Observation,
    pq_capable: bool | None,
    capability_evidence: Evidence | None = None,
) -> Finding:
    """Verdict for one realistic peer.

    ``pq_capable`` is the result of the forced probe: True if the target
    completed a handshake with PQ as the only offered group, False if it
    refused, None if that probe was not run or was inconclusive.
    A peer that the server refused with an alert got no PQ either, so it is
    judged like one that got a classical group, and the finding says so.
    ``capability_evidence`` records that probe; it is attached to SUPPORTED
    and ABSENT findings, the two verdicts that rest on it.
    """
    if not obs.offers_pq:
        raise ValueError(f"peer {obs.peer_profile!r} offers no PQ group; it is a control")

    data: dict[str, JsonValue] = {
        "offered": list(obs.offered),
        "group": obs.group,
        "hrr": obs.hrr,
        "ok": obs.ok,
    }
    if obs.key_shares:
        data["key_shares"] = list(obs.key_shares)
    if obs.alert is not None:
        data["alert"] = obs.alert
    refusal = f"the server refused this client ({obs.alert})" if obs.refused else None
    ev = Evidence(
        kind=EvidenceKind.SELECTED_GROUP if obs.ok else EvidenceKind.ERROR,
        engine=obs.engine,
        summary=refusal or f"selected {obs.group or 'none'}" + (" after HRR" if obs.hrr else ""),
        data=data,
    )

    def finding(verdict: Verdict, reason: str | None = None) -> Finding:
        evidence: tuple[Evidence, ...] = () if verdict is Verdict.INCONCLUSIVE else (ev,)
        if capability_evidence is not None and verdict in {Verdict.SUPPORTED, Verdict.ABSENT}:
            evidence += (capability_evidence,)
        return Finding(
            target=target,
            peer_profile=obs.peer_profile,
            verdict=verdict,
            evidence=evidence,
            reason=reason,
        )

    if obs.pq_selected:
        return finding(Verdict.NEGOTIATED)
    if not obs.ok and refusal is None:
        why = f" ({obs.alert})" if obs.alert else ""
        return finding(Verdict.INCONCLUSIVE, f"handshake did not complete{why}")
    if pq_capable is True:
        return finding(Verdict.SUPPORTED, refusal)
    if pq_capable is False:
        return finding(Verdict.ABSENT, refusal)
    if refusal is not None:
        return finding(Verdict.INCONCLUSIVE, f"{refusal}; PQ capability unknown")
    return finding(Verdict.INCONCLUSIVE, "classical group selected; PQ capability unknown")
