"""Multi-peer verdict engine.

One peer profile is never enough: the same server can negotiate PQ with a
browser-like offer and fall back to classical for an older client. The
engine therefore reports a range, not a single label:

floor    weakest conclusive verdict across peers (what every observed client got)
ceiling  strongest conclusive verdict across peers (what the best client got)
complete False if any peer was inconclusive, so the range may be wider in reality
"""

from collections.abc import Iterable, Mapping

from pydantic import BaseModel, ConfigDict, Field

from pqlatte.evidence import Finding
from pqlatte.verdict import Verdict


class TargetVerdict(BaseModel):
    """What the observed clients got from one target, as a range."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str
    floor: Verdict = Field(description="The weakest conclusive verdict of any client.")
    ceiling: Verdict = Field(description="The strongest conclusive verdict of any client.")
    complete: bool = Field(
        description="False if a client was inconclusive: the range may be wider in reality."
    )
    per_peer: Mapping[str, Verdict] = Field(description="Peer profile to its verdict.")


def _rank(v: Verdict) -> int:
    r = v.rank
    if r is None:
        raise ValueError(f"{v} has no rank")
    return r


def aggregate(findings: Iterable[Finding]) -> TargetVerdict:
    """Combine one target's findings across peer profiles."""
    items = list(findings)
    if not items:
        raise ValueError("no findings to aggregate")
    targets = {f.target for f in items}
    if len(targets) != 1:
        raise ValueError(f"findings span several targets: {sorted(targets)}")

    per_peer: dict[str, Verdict] = {}
    for f in items:
        if f.peer_profile in per_peer:
            raise ValueError(f"duplicate finding for peer profile {f.peer_profile!r}")
        per_peer[f.peer_profile] = f.verdict

    conclusive = [v for v in per_peer.values() if v.is_conclusive]
    if not conclusive:
        floor = ceiling = Verdict.INCONCLUSIVE
    else:
        floor = min(conclusive, key=_rank)
        ceiling = max(conclusive, key=_rank)

    return TargetVerdict(
        target=targets.pop(),
        floor=floor,
        ceiling=ceiling,
        complete=len(conclusive) == len(per_peer),
        per_peer=per_peer,
    )


def aggregate_all(findings: Iterable[Finding]) -> dict[str, TargetVerdict]:
    """Group findings by target and aggregate each group."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.target, []).append(f)
    return {t: aggregate(fs) for t, fs in sorted(groups.items())}
