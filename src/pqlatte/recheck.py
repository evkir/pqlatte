"""Does a saved report follow from its own evidence?

The verdicts come from fixed rules, so they can be derived again from the evidence in the
file. That catches a verdict that somebody changed, also the signer. It does not catch
evidence that somebody made up: for that, repeat the scan.
"""

import json
from typing import Any

from pydantic import ValidationError

from pqlatte.bench import Benchmark
from pqlatte.claim_checks import RULES, ClaimsReport, judge
from pqlatte.discovery import Discovery
from pqlatte.engine import aggregate
from pqlatte.formats import Document, explain
from pqlatte.report import Report, classical_uses

# A field that only this kind of file has. Whatever has none of them is read as a scan.
_KINDS: dict[str, type[Document]] = {
    "claims_sha256": ClaimsReport,
    "services": Discovery,
    "cpu": Benchmark,
}


class Unreadable(ValueError):
    """JSON that should be a report and breaks the rules of one."""

    def __init__(self, reason: str, tool_version: object) -> None:
        super().__init__(reason)
        self.tool_version = tool_version


def _exported(raw: dict[str, Any]) -> bool:
    """SARIF or a CBOM: made from a report, without its evidence."""
    return "schema_version" not in raw and bool(raw.keys() & {"$schema", "bomFormat"})


def load(data: bytes) -> Report | ClaimsReport | None:
    """A JSON report of either kind; None for what has no verdicts to judge, such as HTML.

    Raises Unreadable for a report that its model refuses. The model demands evidence for
    each verdict, so one that claims more than it shows ends here.
    """
    try:
        raw = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(raw, dict) or _exported(raw):
        return None
    model = next((m for field, m in _KINDS.items() if field in raw), Report)
    try:
        found = model.model_validate_json(data)
    except ValidationError as exc:
        raise Unreadable(explain(exc), raw.get("tool_version")) from None
    return found if isinstance(found, Report | ClaimsReport) else None


def _scan_problems(report: Report) -> list[str]:
    problems = []
    for run in report.runs:
        where = f"{run.target} {run.pack}"
        try:
            verdict = aggregate(run.findings) if run.findings else None
        except ValueError as exc:
            problems.append(f"{where}: {exc}")
            continue
        if verdict != run.verdict:
            problems.append(f"{where}: the range does not follow from the findings")
    if report.classical != classical_uses(report.runs):
        problems.append("the classical cryptography listed is not what the evidence shows")
    return problems


def _claim_problems(report: ClaimsReport) -> list[str]:
    runs = {(r.target, r.pack): r for r in report.scan.runs} if report.scan else {}
    again = report.scan.reproduction if report.scan else None
    timeout_s = again.timeout_s if again else 10.0
    problems = []
    for result in report.results:
        claim = result.claim
        run = None
        if claim.check is not None:
            pack = RULES[claim.check].packs[claim.protocol].info.name
            run = runs.get((claim.target or "", pack))
            if run is None:
                problems.append(f"claim {claim.id}: the scan behind it is not in the report")
                continue
        try:
            same = judge(claim, run, timeout_s) == result
        except (KeyError, ValueError):  # evidence that this rule cannot read
            same = False
        if not same:
            problems.append(f"claim {claim.id}: the verdict does not follow from the evidence")
    return problems


def problems(report: Report | ClaimsReport) -> list[str]:
    """What does not follow from the evidence; empty if everything does."""
    if isinstance(report, Report):
        return _scan_problems(report)
    scan = _scan_problems(report.scan) if report.scan else []
    return [*scan, *_claim_problems(report)]
