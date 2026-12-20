"""Verdict levels.

A verdict is a claim about one target as seen by one peer profile. The
levels are ordered by strength of the claim, except INCONCLUSIVE, which
is not a point on that scale: it means the run could not support any claim.

ABSENT        peer offered PQ, target never selected or accepted it
SUPPORTED     target accepts PQ when it is the only option offered
NEGOTIATED    target selects PQ under a realistic peer offer (transcript proof)
VERIFIED      NEGOTIATED, plus implementation checks passed (KAT/differential/rejection)
INCONCLUSIVE  no claim possible (network error, middlebox, ambiguous transcript)
"""

from enum import StrEnum


class Verdict(StrEnum):
    ABSENT = "absent"
    SUPPORTED = "supported"
    NEGOTIATED = "negotiated"
    VERIFIED = "verified"
    INCONCLUSIVE = "inconclusive"

    @property
    def rank(self) -> int | None:
        """Strength of the claim; None for INCONCLUSIVE (not comparable)."""
        return _RANK.get(self)

    @property
    def is_conclusive(self) -> bool:
        return self is not Verdict.INCONCLUSIVE

    def at_least(self, other: "Verdict") -> bool:
        """True if this verdict makes a claim at least as strong as ``other``.

        Any comparison involving INCONCLUSIVE is False.
        """
        a, b = self.rank, other.rank
        return a is not None and b is not None and a >= b


_RANK: dict[Verdict, int] = {
    Verdict.ABSENT: 0,
    Verdict.SUPPORTED: 1,
    Verdict.NEGOTIATED: 2,
    Verdict.VERIFIED: 3,
}
