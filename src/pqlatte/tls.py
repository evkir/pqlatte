"""TLS 1.3 handshake observations and their verdicts.

An observation is what one peer profile saw in one handshake: whether it
completed, which group (or, for SSH, key exchange) was selected and whether
the server sent a HelloRetryRequest. Classification turns one observation into a Finding,
using a separate forced probe (PQ as the only offered group) to tell
SUPPORTED apart from ABSENT.
"""

import re

from pydantic import BaseModel, ConfigDict, Field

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

_PROBE_LINE = re.compile(r"^ok=(?P<ok>[01]) group=(?P<group>\S+) hrr=(?P<hrr>[01])$")


class Observation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    peer_profile: str = Field(min_length=1)
    offered: tuple[str, ...] = Field(min_length=1)
    ok: bool
    group: str | None = None
    hrr: bool = False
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
    ``capability_evidence`` records that probe; it is attached to SUPPORTED
    and ABSENT findings, the two verdicts that rest on it.
    """
    if not obs.offers_pq:
        raise ValueError(f"peer {obs.peer_profile!r} offers no PQ group; it is a control")

    ev = Evidence(
        kind=EvidenceKind.SELECTED_GROUP if obs.ok else EvidenceKind.ERROR,
        engine=obs.engine,
        summary=f"selected {obs.group or 'none'}" + (" after HRR" if obs.hrr else ""),
        data={"offered": list(obs.offered), "group": obs.group, "hrr": obs.hrr, "ok": obs.ok},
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
    if not obs.ok:
        return finding(Verdict.INCONCLUSIVE, "handshake did not complete")
    if pq_capable is True:
        return finding(Verdict.SUPPORTED)
    if pq_capable is False:
        return finding(Verdict.ABSENT)
    return finding(Verdict.INCONCLUSIVE, "classical group selected; PQ capability unknown")
