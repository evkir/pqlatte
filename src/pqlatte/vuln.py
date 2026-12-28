"""Vulnerabilities: what a failed check means for a target.

A Finding answers "how much PQ protection did this peer get". A
Vulnerability answers "what is broken", and must be backed by at least one
FAILED piece of evidence, so a report cannot claim a bug it did not see.
"""

import re
from enum import StrEnum
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from pqlatte.evidence import Evidence, Outcome
from pqlatte.formats import contains

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Vulnerability(BaseModel):
    """A weakness that at least one failed check proves."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(
        description="Stable slug for the weakness class, e.g. mlkem-implicit-rejection",
        json_schema_extra={"pattern": _SLUG.pattern},
    )
    title: str = Field(min_length=1)
    target: str = Field(min_length=1)
    severity: Severity
    evidence: tuple[Evidence, ...] = Field(
        min_length=1,
        description="At least one failed check.",
        json_schema_extra=contains(outcome={"const": Outcome.FAILED.value}),
    )
    cves: tuple[Annotated[str, Field(json_schema_extra={"pattern": _CVE.pattern})], ...] = Field(
        default=(), description="CVE ids, if the weakness has any."
    )
    references: tuple[str, ...] = Field(default=(), description="Links to read more.")

    @field_validator("id")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.fullmatch(v):
            raise ValueError("id must be a lowercase slug: [a-z0-9-], 2-63 chars")
        return v

    @field_validator("cves")
    @classmethod
    def _cve_ids(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        bad = [c for c in v if not _CVE.fullmatch(c)]
        if bad:
            raise ValueError(f"not CVE ids: {bad}")
        return v

    @model_validator(mode="after")
    def _backed_by_failure(self) -> Self:
        if not any(e.outcome is Outcome.FAILED for e in self.evidence):
            raise ValueError("a vulnerability needs at least one failed check as evidence")
        return self
