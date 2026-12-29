"""Scan reports: what was run against what, and the verdicts it supports.

A report is a list of pack runs. Each run is one pack against one target.
A negotiation pack (TLS, SSH) carries findings plus the aggregated verdict
range. An implementation pack (a KEM library behind a harness) has no wire
to negotiate on, so it carries its checks (PASSED or FAILED evidence) and
the vulnerabilities those failures prove. A run that crashed keeps its error
instead, so a broken pack is visible in the report rather than silently
missing.
"""

import platform
import shlex
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.config import JsonDict

from pqlatte import __version__
from pqlatte.classical import ClassicalUse, uses
from pqlatte.engine import TargetVerdict, aggregate
from pqlatte.evidence import Evidence, Finding, Outcome
from pqlatte.formats import Document, when
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

# The rules of PackRun._result_or_error, except that every target has to be the run's.
_RESULT_OR_ERROR: JsonDict = {
    "allOf": [
        when(
            "error",
            {"type": "string"},
            then={
                "verdict": {"type": "null"},
                "checks": {"maxItems": 0},
                "vulnerabilities": {"maxItems": 0},
            },
        ),
        {
            "anyOf": [
                {"properties": {"error": {"type": "string"}}},
                {"properties": {"verdict": {"type": "object"}}},
                {"properties": {"checks": {"minItems": 1}}},
            ]
        },
    ]
}


class PackRun(BaseModel):
    """One pack on one target: findings and checks, or an error."""

    model_config = ConfigDict(frozen=True, extra="forbid", json_schema_extra=_RESULT_OR_ERROR)

    pack: str = Field(min_length=1, description="Name of the pack.")
    pack_version: str = Field(
        min_length=1, description="With the name, it says what the evidence data means."
    )
    target: str = Field(min_length=1, description="As given to the scan.")
    findings: tuple[Finding, ...] = Field(default=(), description="At most one per peer profile.")
    verdict: TargetVerdict | None = Field(
        default=None, description="The range over the findings; null if there are none."
    )
    checks: tuple[Evidence, ...] = Field(
        default=(), description="Tests of the target that are not about one client."
    )
    vulnerabilities: tuple[Vulnerability, ...] = Field(
        default=(), description="What the failed checks mean."
    )
    error: str | None = Field(
        default=None,
        description="Why the pack has no result. It then says nothing about the target.",
    )

    @model_validator(mode="after")
    def _result_or_error(self) -> Self:
        has_result = self.verdict is not None or bool(self.checks)
        if has_result == (self.error is not None):
            raise ValueError("a pack run has a verdict, checks or an error, exactly one kind")
        if self.error is not None and self.vulnerabilities:
            raise ValueError("a failed run cannot report vulnerabilities")
        if any(f.target != self.target for f in self.findings):
            raise ValueError("finding target differs from the run target")
        if any(v.target != self.target for v in self.vulnerabilities):
            raise ValueError("vulnerability target differs from the run target")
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
    def from_results(
        cls,
        pack: str,
        pack_version: str,
        target: str,
        results: Iterable[object],
    ) -> "PackRun":
        """Split what a pack yielded into findings, checks and vulnerabilities.

        Raises TypeError for anything else: dropped, it could be a failed check nobody sees.
        """
        items = tuple(results)
        for r in items:
            if not isinstance(r, Finding | Evidence | Vulnerability):
                raise TypeError(
                    f"the pack yielded a {type(r).__name__},"
                    " not a Finding, Evidence or Vulnerability"
                )
        findings = tuple(r for r in items if isinstance(r, Finding))
        checks = tuple(r for r in items if isinstance(r, Evidence))
        vulns = tuple(r for r in items if isinstance(r, Vulnerability))
        if not findings and not checks:
            return cls.failed(pack, pack_version, target, "pack produced no findings or checks")
        return cls(
            pack=pack,
            pack_version=pack_version,
            target=target,
            findings=findings,
            verdict=aggregate(findings) if findings else None,
            checks=checks,
            vulnerabilities=vulns,
        )

    @classmethod
    def failed(cls, pack: str, pack_version: str, target: str, error: str) -> "PackRun":
        return cls(pack=pack, pack_version=pack_version, target=target, error=error)

    def below(self, threshold: Verdict) -> bool:
        """True unless every peer reached ``threshold`` conclusively.

        Runs without findings (implementation checks only) have no verdict
        to compare and are never below; their failures are vulnerabilities.
        """
        if self.error is not None:
            return True
        v = self.verdict
        return v is not None and (not v.complete or not v.floor.at_least(threshold))

    @property
    def failed_checks(self) -> list[Evidence]:
        return [c for c in self.checks if c.outcome is Outcome.FAILED]

    @property
    def checks_state(self) -> str:
        """failed if any check failed, passed if at least one passed, else unchecked."""
        if self.failed_checks:
            return "failed"
        if any(c.outcome is Outcome.PASSED for c in self.checks):
            return "passed"
        return "unchecked"

    @property
    def unassessed(self) -> bool:
        """The run finished without one conclusive result, so it says nothing.

        A partly assessed target (some peers or checks unclear) is not
        unassessed: its verdict is marked incomplete instead.
        """
        if self.error is not None:
            return False
        if self.verdict is not None and self.verdict.floor.is_conclusive:
            return False
        return self.checks_state == "unchecked"


def classical_uses(runs: Iterable[PackRun]) -> tuple[ClassicalUse, ...]:
    """What all packs together saw, per target."""
    seen: dict[str, list[Evidence]] = {}
    for r in runs:
        found = [e for f in r.findings for e in f.evidence]
        seen.setdefault(r.target, []).extend([*found, *r.checks])
    return tuple(u for target, evidence in seen.items() for u in uses(target, evidence))


class Skipped(BaseModel):
    """A pack the scope does not allow on a target the scope does list."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack: str = Field(description="Name of the pack.")
    target: str = Field(description="As given to the scan.")
    reason: str = Field(description="What the scope does not allow.")


class ScopeRef(BaseModel):
    """The authorization a scan ran under."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(description="The name in the scope file.")
    sha256: str = Field(description="Of the scope file.")


class Reproduction(BaseModel):
    """What it takes to run the scan again, besides the scope file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    targets: tuple[str, ...] = Field(description="Every target that was asked for.")
    packs: tuple[str, ...] = Field(
        default=(), description="As named by the caller. Empty: every default pack."
    )
    peers: tuple[str, ...] = Field(
        default=(), description="Peer profiles named by the caller. Empty: each pack's own set."
    )
    timeout_s: float = Field(description="Seconds to wait for one answer.")
    python: str = Field(default_factory=platform.python_version, description="Python version.")
    platform: str = Field(
        default_factory=lambda: f"{platform.system()} {platform.machine()}",
        description="Operating system and machine that ran the scan.",
    )

    def command(self, scoped: bool) -> str:
        """The scan again, for a shell. The report has the hash of the scope file."""
        args = ["pqlatte", "scan", *self.targets]
        args += ["--scope", "scope.toml"] if scoped else []
        args += [a for name in self.packs for a in ("--pack", name)]
        args += [a for name in self.peers for a in ("--peer", name)]
        return shlex.join([*args, "--timeout", f"{self.timeout_s:g}"])


class Report(Document):
    """What `pqlatte scan --format json` writes."""

    tool: str = Field(default="pqlatte", description="Always pqlatte.")
    tool_version: str = Field(default=__version__, description="Release that wrote the file.")
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scope: ScopeRef | None = Field(
        default=None, description="The authorization. Null: only libraries on this machine."
    )
    reproduction: Reproduction | None = Field(
        default=None, description="How to run the scan again. Null: not recorded."
    )
    runs: tuple[PackRun, ...] = Field(default=(), description="One pack on one target each.")
    skipped: tuple[Skipped, ...] = Field(
        default=(), description="Packs that the scope does not allow on a target."
    )
    classical: tuple[ClassicalUse, ...] = Field(
        default=(),
        description="RSA, ECC and finite-field cryptography that the targets used, accepted or"
        " listed. Follows from the evidence in `runs`.",
    )

    @property
    def errors(self) -> list[PackRun]:
        return [r for r in self.runs if r.error is not None]

    def unassessed(self, explicit: bool = True) -> list[PackRun]:
        """Runs without a conclusive result that the caller should hear about.

        ``explicit``: the caller chose the packs, so each one counts.
        Otherwise a target is fine if any pack assessed it: the SSH pack says
        nothing about a TLS port, and nobody asked it to.
        """
        assessed = {r.target for r in self.runs if r.error is None and not r.unassessed}
        return [r for r in self.runs if r.unassessed and (explicit or r.target not in assessed)]

    @property
    def vulnerabilities(self) -> list[Vulnerability]:
        return [v for r in self.runs for v in r.vulnerabilities]


# --- SARIF 2.1.0 -------------------------------------------------------------

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/evkir/pqlatte"


def _utc(ts: datetime) -> str:
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z")


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _location(target: str) -> list[dict[str, Any]]:
    return [{"logicalLocations": [{"name": target, "kind": "resource"}]}]


def _sarif_vulnerability(run: PackRun, vuln: Vulnerability) -> dict[str, Any]:
    failed = "; ".join(e.summary for e in vuln.evidence if e.outcome is Outcome.FAILED)
    return {
        "ruleId": run.pack,
        "locations": _location(run.target),
        "kind": "fail",
        "level": _SARIF_LEVEL[vuln.severity],
        "message": {"text": f"{run.target}: {vuln.title}: {failed}"},
        "properties": {
            "vulnerability": vuln.id,
            "severity": vuln.severity.value,
            "cves": list(vuln.cves),
        },
    }


def _sarif_checks(run: PackRun) -> dict[str, Any]:
    """Implementation checks with no vulnerability: pass if they passed, else open."""
    ok = run.checks_state == "passed"
    return {
        "ruleId": run.pack,
        "locations": _location(run.target),
        "kind": "pass" if ok else "open",
        "level": "none",
        "message": {"text": f"{run.target}: " + "; ".join(c.summary for c in run.checks)},
    }


def _sarif_results(run: PackRun) -> list[dict[str, Any]]:
    """The verdict (or error) result, then one result per vulnerability.

    A checks-only run without vulnerabilities gets one pass/open result so a
    clean implementation is visible in the report too.
    """
    out: list[dict[str, Any]] = []
    if run.verdict is not None or run.error is not None:
        out.append(_sarif_result(run))
    elif not run.vulnerabilities:
        out.append(_sarif_checks(run))
    out += [_sarif_vulnerability(run, v) for v in run.vulnerabilities]
    return out


def _sarif_result(run: PackRun) -> dict[str, Any]:
    """One SARIF result per pack run, judged by the weakest peer (the floor).

    ABSENT is an error and SUPPORTED a warning: PQ is available but a real
    client still ends up classical. NEGOTIATED and above pass. Inconclusive
    or crashed runs are left open for review.
    """
    base: dict[str, Any] = {"ruleId": run.pack, "locations": _location(run.target)}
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
                        "toolExecutionNotifications": [
                            {
                                "level": "note",
                                "message": {"text": f"{x.target}: {x.pack} skipped: {x.reason}"},
                            }
                            for x in report.skipped
                        ],
                    }
                ],
                "results": [x for r in report.runs for x in _sarif_results(r)],
            }
        ],
    }
