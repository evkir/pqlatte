"""Does a saved report follow from its own evidence?

The verdicts come from fixed rules, so they can be derived again from the evidence in the
file. That catches a verdict that somebody changed, also the signer. It does not catch
evidence that somebody made up: for that, repeat the scan.
"""

from pydantic import ValidationError

from pqlatte.claim_checks import RULES, ClaimsReport, judge
from pqlatte.engine import aggregate
from pqlatte.report import Report, classical_uses


def load(data: bytes) -> Report | ClaimsReport | None:
    """A JSON report of either kind; None for anything else, such as HTML."""
    for model in (Report, ClaimsReport):
        try:
            return model.model_validate_json(data)
        except ValidationError:
            continue
    return None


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
