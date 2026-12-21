"""Scan reports: what was run against what, and the verdicts it supports.

A report is a list of pack runs. Each run is one pack against one target and
carries the raw findings (with their evidence) plus the aggregated verdict
range. A run that crashed keeps its error instead of a verdict, so a broken
pack is visible in the report rather than silently missing.
"""

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from pqlatte import __version__
from pqlatte.engine import TargetVerdict, aggregate
from pqlatte.evidence import Finding
from pqlatte.verdict import Verdict

SCHEMA_VERSION = "1"


class PackRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    pack: str = Field(min_length=1)
    pack_version: str = Field(min_length=1)
    target: str = Field(min_length=1)
    findings: tuple[Finding, ...] = ()
    verdict: TargetVerdict | None = None
    error: str | None = None

    @model_validator(mode="after")
    def _verdict_or_error(self) -> Self:
        if (self.verdict is None) == (self.error is None):
            raise ValueError("a pack run has either a verdict or an error, not both")
        if any(f.target != self.target for f in self.findings):
            raise ValueError("finding target differs from the run target")
        return self

    @classmethod
    def from_findings(
        cls, pack: str, pack_version: str, target: str, findings: Iterable[Finding]
    ) -> "PackRun":
        items = tuple(findings)
        if not items:
            return cls.failed(pack, pack_version, target, "pack produced no findings")
        return cls(
            pack=pack,
            pack_version=pack_version,
            target=target,
            findings=items,
            verdict=aggregate(items),
        )

    @classmethod
    def failed(cls, pack: str, pack_version: str, target: str, error: str) -> "PackRun":
        return cls(pack=pack, pack_version=pack_version, target=target, error=error)

    def below(self, threshold: Verdict) -> bool:
        """True unless every peer reached ``threshold`` conclusively."""
        v = self.verdict
        return v is None or not v.complete or not v.floor.at_least(threshold)


class Report(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = SCHEMA_VERSION
    tool: str = "pqlatte"
    tool_version: str = __version__
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    runs: tuple[PackRun, ...] = ()

    @property
    def errors(self) -> list[PackRun]:
        return [r for r in self.runs if r.error is not None]

    def to_json(self) -> str:
        return self.model_dump_json(indent=2) + "\n"
