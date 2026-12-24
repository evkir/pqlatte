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

from pqlatte import __version__
from pqlatte.classical import ClassicalUse, uses
from pqlatte.engine import TargetVerdict, aggregate
from pqlatte.evidence import Evidence, Finding, Outcome
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

SCHEMA_VERSION = "1"


class PackRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    pack: str = Field(min_length=1)
    pack_version: str = Field(min_length=1)
    target: str = Field(min_length=1)
    findings: tuple[Finding, ...] = ()
    verdict: TargetVerdict | None = None
    checks: tuple[Evidence, ...] = ()
    vulnerabilities: tuple[Vulnerability, ...] = ()
    error: str | None = None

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
        results: Iterable[Finding | Evidence | Vulnerability],
    ) -> "PackRun":
        """Split what a pack yielded into findings, checks and vulnerabilities."""
        items = tuple(results)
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

    pack: str
    target: str
    reason: str


class ScopeRef(BaseModel):
    """The authorization a scan ran under."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    sha256: str  # of the scope file


class Reproduction(BaseModel):
    """What it takes to run the scan again, besides the scope file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    targets: tuple[str, ...]
    packs: tuple[str, ...] = ()  # as named by the caller; empty: every default pack
    peers: tuple[str, ...] = ()  # empty: each pack's own set
    timeout_s: float
    python: str = Field(default_factory=platform.python_version)
    platform: str = Field(default_factory=lambda: f"{platform.system()} {platform.machine()}")

    def command(self, scoped: bool) -> str:
        """The scan again, for a shell. The report has the hash of the scope file."""
        args = ["pqlatte", "scan", *self.targets]
        args += ["--scope", "scope.toml"] if scoped else []
        args += [a for name in self.packs for a in ("--pack", name)]
        args += [a for name in self.peers for a in ("--peer", name)]
        return shlex.join([*args, "--timeout", f"{self.timeout_s:g}"])


class Report(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = SCHEMA_VERSION
    tool: str = "pqlatte"
    tool_version: str = __version__
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scope: ScopeRef | None = None  # None: only local library targets
    reproduction: Reproduction | None = None  # None: a report that predates it
    runs: tuple[PackRun, ...] = ()
    skipped: tuple[Skipped, ...] = ()
    # RSA, ECC and finite-field cryptography the targets used, accepted or listed.
    classical: tuple[ClassicalUse, ...] = ()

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

    def to_json(self) -> str:
        return self.model_dump_json(indent=2) + "\n"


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
