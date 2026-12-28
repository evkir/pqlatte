"""Does a saved report follow from its own evidence?

The verdicts come from fixed rules, so they can be derived again from the evidence in the
file. That catches a verdict that somebody changed, also the signer. It does not catch
evidence that somebody made up: for that, repeat the scan.
"""

import json
from typing import Any, get_args

from pydantic import ValidationError

from pqlatte import client_fo
from pqlatte.bench import Benchmark
from pqlatte.claim_checks import RULES, ClaimsReport, judge
from pqlatte.discovery import Discovery
from pqlatte.engine import aggregate
from pqlatte.evidence import IMPL_PROOF, Evidence, EvidenceKind, Finding, Outcome
from pqlatte.evidence_data import SHAPES, Measured, outcome_of
from pqlatte.formats import Document, explain
from pqlatte.packs import AttackPack
from pqlatte.report import PackRun, Report, classical_uses
from pqlatte.ssh import PQ_KEX
from pqlatte.tls import PQ_GROUPS
from pqlatte.verdict import Verdict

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


_BUILTIN: dict[str, type[AttackPack]] = {p.info.name: p for p in SHAPES}
# Packs that judge a client by its handshake, and what counts as post-quantum there.
_NEGOTIATION = {
    "tls-pq-negotiation": PQ_GROUPS,
    "tls-server-library": PQ_GROUPS,
    "ssh-pq-kex": PQ_KEX,
}


def _measured(pack: type[AttackPack], ev: Evidence) -> Measured | None:
    """The numbers of a test, if this evidence has any."""
    if ev.kind in {EvidenceKind.ERROR, EvidenceKind.LIBRARY}:
        return None
    for shape in SHAPES[pack]:
        if issubclass(shape, get_args(Measured)):
            try:
                found = shape.model_validate(ev.data)
            except ValidationError:
                continue
            return found if isinstance(found, Measured) else None
    return None


def _selected(finding: Finding, names: frozenset[str]) -> str | None:
    """Why the handshake of this client does not show what the verdict says.

    The first evidence is the client's own handshake, the second the probe that
    offers nothing but post-quantum. An inconclusive finding has neither.
    """
    if finding.verdict is Verdict.INCONCLUSIVE:
        return None
    own, *others = finding.evidence
    got = own.data.get("group") if own.data.get("ok") else None
    if (got in names) != finding.verdict.at_least(Verdict.NEGOTIATED):
        return f"{finding.verdict.value}, but the client got {got or 'no connection'}"
    if finding.verdict is Verdict.VERIFIED:
        tested = {e.data.get("level") for e in finding.evidence if e.kind in IMPL_PROOF}
        if tested != {client_fo.GROUPS.get(str(got))}:
            return f"verified, but no test is about the ML-KEM of {got}"
    if finding.verdict.at_least(Verdict.NEGOTIATED):
        return None
    probe = others[0].data if others else {}
    listed = probe.get("server_kex")
    can = bool(probe.get("ok")) or (
        isinstance(listed, list) and any(name in names for name in listed)
    )
    if can != (finding.verdict is Verdict.SUPPORTED):
        does = "takes" if can else "does not take"
        return f"{finding.verdict.value}, but the server {does} post-quantum if it is all there is"
    return None


def run_problems(run: PackRun) -> list[str]:
    """Verdicts and outcomes of a built-in pack that its own evidence contradicts."""
    pack = _BUILTIN.get(run.pack)
    if pack is None:
        return []  # what a pack by others means is not known here
    problems = []
    if names := _NEGOTIATION.get(run.pack):
        problems += [
            f"client {f.peer_profile}: {why}" for f in run.findings if (why := _selected(f, names))
        ]
    everything = [
        *run.checks,
        *(e for f in run.findings for e in f.evidence),
        *(e for v in run.vulnerabilities for e in v.evidence),
    ]
    for ev in everything:
        result = _measured(pack, ev)
        if result is not None and outcome_of(result) is not ev.outcome:
            problems.append(f"{ev.outcome.value}, but the numbers say otherwise: {ev.summary}")
    failed = any(e.outcome is Outcome.FAILED for e in run.checks)
    if failed != bool(run.vulnerabilities):
        problems.append("the vulnerabilities do not follow from the failed checks")
    return list(dict.fromkeys(problems))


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
        problems += [f"{where}: {p}" for p in run_problems(run)]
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
