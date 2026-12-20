"""Evidence and findings.

Every conclusive verdict must carry evidence. The model enforces the
minimum evidence each level needs, so a report cannot claim more than
its artifacts show.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, model_validator

from pqlatte.verdict import Verdict


class EvidenceKind(StrEnum):
    HANDSHAKE_TRANSCRIPT = "handshake_transcript"
    SELECTED_GROUP = "selected_group"
    HELLO_RETRY = "hello_retry"
    KAT = "kat"
    DIFFERENTIAL = "differential"
    REJECTION = "rejection"
    TIMING = "timing"
    ENGINE_LOG = "engine_log"
    ERROR = "error"


# Proof that PQ was actually selected on the wire.
WIRE_PROOF = frozenset({EvidenceKind.HANDSHAKE_TRANSCRIPT, EvidenceKind.SELECTED_GROUP})
# Proof that the implementation behind the handshake behaves correctly.
IMPL_PROOF = frozenset({EvidenceKind.KAT, EvidenceKind.DIFFERENTIAL, EvidenceKind.REJECTION})


def _aware(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware")
    return ts.astimezone(UTC)


class Evidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: EvidenceKind
    engine: str = Field(min_length=1, description="Engine that produced it, e.g. openssl-3.5")
    summary: str = Field(min_length=1)
    data: dict[str, JsonValue] = Field(default_factory=dict)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    observed_at: Annotated[datetime, AfterValidator(_aware)] = Field(
        default_factory=lambda: datetime.now(UTC)
    )


class Finding(BaseModel):
    """One verdict for one target, as seen by one peer profile."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str = Field(min_length=1)
    peer_profile: str = Field(min_length=1)
    verdict: Verdict
    evidence: tuple[Evidence, ...] = ()
    reason: str | None = None

    @model_validator(mode="after")
    def _evidence_matches_claim(self) -> Self:
        kinds = {e.kind for e in self.evidence}
        v = self.verdict
        if v is Verdict.INCONCLUSIVE:
            if not self.reason:
                raise ValueError("inconclusive finding needs a reason")
            return self
        if not self.evidence:
            raise ValueError(f"{v} finding needs evidence")
        if v.at_least(Verdict.NEGOTIATED) and not kinds & WIRE_PROOF:
            raise ValueError(f"{v} needs wire proof: one of {sorted(WIRE_PROOF)}")
        if v is Verdict.VERIFIED and not kinds & IMPL_PROOF:
            raise ValueError(f"verified needs implementation proof: one of {sorted(IMPL_PROOF)}")
        return self
