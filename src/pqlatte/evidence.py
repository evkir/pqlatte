"""Evidence and findings.

Every conclusive verdict must carry evidence. The model enforces the
minimum evidence each level needs, so a report cannot claim more than
its artifacts show.
"""

from collections.abc import Iterable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, model_validator
from pydantic.config import JsonDict

from pqlatte.formats import contains, when
from pqlatte.verdict import Verdict


class EvidenceKind(StrEnum):
    """What sort of observation or test this is."""

    HANDSHAKE_TRANSCRIPT = "handshake_transcript"
    SELECTED_GROUP = "selected_group"
    HELLO_RETRY = "hello_retry"
    KAT = "kat"
    DIFFERENTIAL = "differential"
    REJECTION = "rejection"
    INPUT_VALIDATION = "input_validation"  # not proof of a correct KEM
    CERTIFICATE = "certificate"
    INVENTORY = "inventory"  # algorithms a target accepts or lists
    LIBRARY = "library"  # the file a server process has loaded
    TIMING = "timing"
    ENGINE_LOG = "engine_log"
    ERROR = "error"


class Outcome(StrEnum):
    """What a piece of evidence says about the check that produced it."""

    OBSERVED = "observed"  # a fact, not a pass/fail check (e.g. selected group)
    PASSED = "passed"
    FAILED = "failed"


# Proof that PQ was actually selected on the wire.
WIRE_PROOF = frozenset({EvidenceKind.HANDSHAKE_TRANSCRIPT, EvidenceKind.SELECTED_GROUP})
# Checks of the implementation behind the handshake. Only a PASSED result of
# one of these counts as implementation proof; a FAILED one forbids VERIFIED.
IMPL_PROOF = frozenset({EvidenceKind.KAT, EvidenceKind.DIFFERENTIAL, EvidenceKind.REJECTION})


def _aware(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        raise ValueError("observed_at must be timezone-aware")
    return ts.astimezone(UTC)


class Evidence(BaseModel):
    """One thing that was seen, or one test with its outcome."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: EvidenceKind
    engine: str = Field(min_length=1, description="Engine that produced it, e.g. openssl-3.5")
    summary: str = Field(
        min_length=1, description="For people. The wording can change in any release."
    )
    outcome: Outcome = Field(
        default=Outcome.OBSERVED, description="observed: a fact, not a test that can fail."
    )
    data: dict[str, JsonValue] = Field(
        default_factory=dict, description="For programs. The pack decides what is in it."
    )
    artifact_sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", description="Of the file that was tested, if any."
    )
    observed_at: Annotated[datetime, AfterValidator(_aware)] = Field(
        default_factory=lambda: datetime.now(UTC), description="With a time zone."
    )


def _any_of(values: Iterable[str]) -> JsonDict:
    return {"enum": [*sorted(values)]}


_FAILED = contains(outcome={"const": Outcome.FAILED.value})
# The rules of Finding._evidence_matches_claim.
_VERDICT_NEEDS: JsonDict = {
    "allOf": [
        when(
            "verdict",
            {"const": Verdict.INCONCLUSIVE.value},
            then={"reason": {"type": "string", "minLength": 1}},
            otherwise={"evidence": {"minItems": 1}},
        ),
        when(
            "verdict",
            _any_of((Verdict.NEGOTIATED, Verdict.VERIFIED)),
            then={
                "evidence": contains(
                    kind=_any_of(WIRE_PROOF), outcome=_any_of((Outcome.OBSERVED, Outcome.PASSED))
                )
            },
        ),
        when(
            "verdict",
            {"const": Verdict.VERIFIED.value},
            then={
                "evidence": {
                    **contains(kind=_any_of(IMPL_PROOF), outcome={"const": Outcome.PASSED.value}),
                    "not": _FAILED,
                }
            },
        ),
    ]
}


class Finding(BaseModel):
    """One verdict for one target, as seen by one peer profile."""

    model_config = ConfigDict(frozen=True, extra="forbid", json_schema_extra=_VERDICT_NEEDS)

    target: str = Field(min_length=1)
    peer_profile: str = Field(min_length=1, description="The client that was imitated.")
    verdict: Verdict
    evidence: tuple[Evidence, ...] = Field(
        default=(), description="What the verdict rests on. Each verdict needs its own kinds."
    )
    reason: str | None = Field(
        default=None, description="Why the verdict is not better. Needed if it is inconclusive."
    )

    @model_validator(mode="after")
    def _evidence_matches_claim(self) -> Self:
        # Failed checks never count as proof of anything.
        kinds = {e.kind for e in self.evidence if e.outcome is not Outcome.FAILED}
        v = self.verdict
        if v is Verdict.INCONCLUSIVE:
            if not self.reason:
                raise ValueError("inconclusive finding needs a reason")
            return self
        if not self.evidence:
            raise ValueError(f"{v} finding needs evidence")
        if v.at_least(Verdict.NEGOTIATED) and not kinds & WIRE_PROOF:
            raise ValueError(f"{v} needs wire proof: one of {sorted(WIRE_PROOF)}")
        if v is Verdict.VERIFIED:
            failed = [e.summary for e in self.evidence if e.outcome is Outcome.FAILED]
            if failed:
                raise ValueError(f"verified is impossible with a failed check: {failed[0]}")
            if not any(e.kind in IMPL_PROOF and e.outcome is Outcome.PASSED for e in self.evidence):
                raise ValueError(
                    f"verified needs a passed implementation check: one of {sorted(IMPL_PROOF)}"
                )
        return self
