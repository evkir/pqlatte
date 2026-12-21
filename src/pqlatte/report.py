"""Scan reports: what was run against what, and the verdicts it supports.

A report is a list of pack runs. Each run is one pack against one target and
carries the raw findings (with their evidence) plus the aggregated verdict
range. A run that crashed keeps its error instead of a verdict, so a broken
pack is visible in the report rather than silently missing.
"""

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Self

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


# --- SARIF 2.1.0 -------------------------------------------------------------

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/evkir/pqlatte"


def _utc(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _sarif_result(run: PackRun) -> dict[str, Any]:
    """One SARIF result per pack run, judged by the weakest peer (the floor).

    ABSENT is an error and SUPPORTED a warning: PQ is available but a real
    client still ends up classical. NEGOTIATED and above pass. Inconclusive
    or crashed runs are left open for review.
    """
    base: dict[str, Any] = {
        "ruleId": run.pack,
        "locations": [
            {"logicalLocations": [{"name": run.target, "kind": "resource"}]},
        ],
    }
    v = run.verdict
    if v is None:
        return base | {
            "kind": "open",
            "level": "none",
            "message": {"text": f"{run.target}: {run.pack} failed: {run.error}"},
        }
    peers = ", ".join(f"{p}={x.value}" for p, x in sorted(v.per_peer.items()))
    text = f"{run.target}: {v.floor.value}..{v.ceiling.value} ({peers})"
    props = {
        "floor": v.floor.value,
        "ceiling": v.ceiling.value,
        "complete": v.complete,
        "perPeer": {p: x.value for p, x in v.per_peer.items()},
    }
    if v.floor is Verdict.ABSENT:
        kind, level = "fail", "error"
    elif v.floor is Verdict.SUPPORTED:
        kind, level = "fail", "warning"
    elif v.floor.is_conclusive and v.complete:
        kind, level = "pass", "none"
    else:
        kind, level = "open", "none"
    return base | {
        "kind": kind,
        "level": level,
        "message": {"text": text},
        "properties": props,
    }


def to_sarif(report: Report, pack_summaries: dict[str, str] | None = None) -> dict[str, Any]:
    summaries = pack_summaries or {}
    versions: dict[str, str] = {}
    for r in report.runs:
        versions.setdefault(r.pack, r.pack_version)
    rules = [
        {
            "id": name,
            "name": name,
            "shortDescription": {"text": summaries.get(name, name)},
            "properties": {"packVersion": version},
        }
        for name, version in sorted(versions.items())
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.tool_version,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": not report.errors,
                        "startTimeUtc": _utc(report.started_at),
                        "endTimeUtc": _utc(report.finished_at),
                    }
                ],
                "results": [_sarif_result(r) for r in report.runs],
            }
        ],
    }
