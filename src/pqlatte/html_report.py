"""The scan report as one HTML file, for people.

Everything in it is also in the JSON report; this adds an order to read it in:
what is broken, what each target gives its clients, what a migration has to
replace, then every piece of evidence. There is no overall score, because no
formula for one would be evidence.

Names in certificates, SSH banners and error texts come from the systems under
test, which may be hostile. So every value is escaped, control and
direction-changing characters are shown as codes, there is no script, and a
Content-Security-Policy allows nothing but the page's own style.
"""

import base64
import hashlib
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from html import escape

from pqlatte.claim_checks import ClaimResult, ClaimsReport, ClaimVerdict
from pqlatte.evidence import Evidence, Finding, Outcome
from pqlatte.report import PackRun, Report
from pqlatte.text import visible
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

_STYLE = """
:root { color-scheme: light dark; --bg: #ffffff; --ink: #191919; --muted: #666666;
  --line: #dddddd; --soft: #f5f5f5; --range: #257de0; }
@media (prefers-color-scheme: dark) { :root { --bg: #191919; --ink: #efefef;
  --muted: #9c9c9c; --line: #3a3a3a; --soft: #242424; --range: #338ced; } }
* { box-sizing: border-box; }
body { margin: 0 auto; padding: 2rem 1.25rem 4rem; max-width: 72rem; background: var(--bg);
  color: var(--ink); font: 1rem/1.5 system-ui, sans-serif; }
h1 { margin: 0 0 .25rem; font-size: 1.6rem; }
h2 { margin: 2.5rem 0 .75rem; font-size: 1.25rem; }
h3 { margin: 1.75rem 0 .5rem; font-size: 1rem; overflow-wrap: anywhere; }
p { margin: .5rem 0; max-width: 48rem; }
a { color: inherit; }
code, pre { font: .85rem/1.45 ui-monospace, monospace; overflow-wrap: anywhere; }
pre { margin: .5rem 0; padding: .75rem; background: var(--soft); white-space: pre-wrap; }
.muted { color: var(--muted); }
.wide { overflow-x: auto; }
table { width: 100%; min-width: 44rem; border-collapse: collapse; }
th, td { padding: .5rem .75rem .5rem 0; border-bottom: 1px solid var(--line); text-align: left;
  vertical-align: top; overflow-wrap: anywhere; }
th { font-weight: 600; white-space: nowrap; }
.state { white-space: nowrap; }
.state::before { content: ""; display: inline-block; width: .6rem; height: .6rem;
  margin-right: .45rem; border-radius: 50%; border: 2px solid var(--dot, var(--muted));
  background: var(--dot, transparent); }
.good { --dot: #0aac23; }
.warning { --dot: #fbb315; }
.serious { --dot: #f18a59; }
.critical { --dot: #dc3c3d; }
.range { display: flex; gap: 2px; width: 8rem; margin: .45rem 0 0; }
.range i { flex: 1; height: .45rem; background: var(--line); }
.range i.on { background: var(--range); }
blockquote { margin: .5rem 0; padding-left: .75rem; border-left: 3px solid var(--line); }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .25rem 1rem; margin: 1rem 0; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
details { border-bottom: 1px solid var(--line); padding: .5rem 0; }
summary { cursor: pointer; overflow-wrap: anywhere; }
@media print { body { max-width: none; padding: 0; } .range i.on { print-color-adjust: exact; } }
"""

_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'"
)

# The same judgement as the SARIF report.
_VERDICT_CLASS = {
    Verdict.ABSENT: "critical",
    Verdict.SUPPORTED: "warning",
    Verdict.NEGOTIATED: "good",
    Verdict.VERIFIED: "good",
    Verdict.INCONCLUSIVE: "",
}
_SEVERITY_CLASS = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "critical",
    Severity.MEDIUM: "serious",
    Severity.LOW: "warning",
    Severity.INFO: "",
}
_CLAIM_CLASS = {
    ClaimVerdict.CONFIRMED: "good",
    ClaimVerdict.REFUTED: "critical",
    ClaimVerdict.INCONCLUSIVE: "",
    ClaimVerdict.NOT_TESTABLE: "",
}
_STATE_CLASS = {"passed": "good", "failed": "critical"}
_SCALE = [v for v in Verdict if v.is_conclusive]

_MEANING = {
    Verdict.ABSENT: "A client offered post-quantum key exchange and the target did not use it.",
    Verdict.SUPPORTED: "The target can do it, but this client still got a classical connection.",
    Verdict.NEGOTIATED: "This client got post-quantum key exchange, seen in the handshake.",
    Verdict.VERIFIED: "Negotiated, and the implementation passed its checks.",
    Verdict.INCONCLUSIVE: "Nothing can be said, for the reason given. It is not a pass.",
}


def _t(value: object) -> str:
    """Any value as harmless text."""
    return escape(visible(value, keep="\n\t"))


def _state(css: str, label: object) -> str:
    return f'<span class="state {css}">{_t(label)}</span>'


def _table(head: Iterable[str], rows: Iterable[Iterable[str]]) -> str:
    """``rows`` are HTML already."""
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>\n" for row in rows)
    top = "".join(f'<th scope="col">{_t(h)}</th>' for h in head)
    return (
        f'<div class="wide"><table>\n<thead><tr>{top}</tr></thead>\n<tbody>\n{body}</tbody>\n'
        "</table></div>\n"
    )


def _section(title: str, body: str) -> str:
    return f"<section>\n<h2>{_t(title)}</h2>\n{body}</section>\n" if body else ""


def _utc(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _link(url: str) -> str:
    if not url.startswith(("https://", "http://")):
        return _t(url)
    return f'<a href="{_t(url)}" rel="noreferrer">{_t(url)}</a>'


def _counts(report: Report) -> str:
    found = [v.severity for v in report.vulnerabilities]
    return ", ".join(f"{found.count(s)} {s.value}" for s in reversed(Severity) if s in found)


def _header(report: Report) -> str:
    scope = "none, local programs only"
    if report.scope is not None:
        scope = f"{_t(report.scope.name)}<br><code>sha256 {_t(report.scope.sha256)}</code>"
    facts = [
        ("Started", _utc(report.started_at)),
        ("Finished", _utc(report.finished_at)),
        ("Targets", len({r.target for r in report.runs})),
        ("Vulnerabilities", _counts(report) or "none proven"),
        ("Tool", f"{report.tool} {report.tool_version}"),
    ]
    rows = "".join(f"<dt>{name}</dt><dd>{_t(value)}</dd>\n" for name, value in facts)
    return (
        f"<header>\n<h1>PQLatte scan report</h1>\n"
        f"<dl>\n{rows}<dt>Authorized by scope</dt><dd>{scope}</dd>\n</dl>\n</header>\n"
    )


def _vulnerability(v: Vulnerability) -> str:
    failed = "".join(
        f"<li>{_t(e.summary)}</li>\n" for e in v.evidence if e.outcome is Outcome.FAILED
    )
    refs = "".join(f"<li>{_link(r)}</li>\n" for r in v.references)
    cves = f"<p>{_t(', '.join(v.cves))}</p>\n" if v.cves else ""
    return (
        f"<article>\n<h3>{_t(v.title)}</h3>\n"
        f"<p>{_state(_SEVERITY_CLASS[v.severity], v.severity.value)} on"
        f" <code>{_t(v.target)}</code></p>\n{cves}"
        f"<ul>\n{failed}</ul>\n"
        + (f"<details><summary>References</summary><ul>\n{refs}</ul></details>\n" if refs else "")
        + "</article>\n"
    )


def _vulnerabilities(report: Report) -> str:
    found = sorted(report.vulnerabilities, key=lambda v: -list(Severity).index(v.severity))
    if not found:
        return "<p>None proven by the packs that ran. That is not proof that there are none.</p>\n"
    return "".join(map(_vulnerability, found))


def _reasons(run: PackRun) -> dict[str, list[str]]:
    """Why clients were inconclusive, and which."""
    by: dict[str, list[str]] = {}
    for f in run.findings:
        if f.verdict is Verdict.INCONCLUSIVE:
            by.setdefault(str(f.reason), []).append(f.peer_profile)
    return by


def _gaps(report: Report) -> str:
    """What this report says nothing about, so silence is not read as a pass."""
    alone = report.unassessed(explicit=False)
    found = [(r.target, f"pack failed: {r.error}", r.pack) for r in report.errors]
    for r in report.runs:
        why = _reasons(r)
        if r.unassessed:
            text = "; ".join(["no conclusive result", *why])
            text += "" if r in alone else "; other packs did assess this target"
            found.append((r.target, text, r.pack))
        else:
            found += [(r.target, f"{', '.join(c)}: {reason}", r.pack) for reason, c in why.items()]
    found += [(x.target, f"skipped: {x.reason}", x.pack) for x in report.skipped]
    rows: dict[tuple[str, str], list[str]] = {}
    for target, text, pack in found:
        rows.setdefault((target, text), []).append(pack)
    if not rows:
        return ""
    return _table(
        ("Target", "Packs", "Why"),
        (
            (f"<code>{_t(target)}</code>", _t(", ".join(names)), _t(text))
            for (target, text), names in rows.items()
        ),
    )


def _range(run: PackRun) -> str:
    v = run.verdict
    if v is None or not v.floor.is_conclusive:
        return ""
    cells = "".join(
        '<i class="on"></i>' if s.at_least(v.floor) and v.ceiling.at_least(s) else "<i></i>"
        for s in _SCALE
    )
    return f'<div class="range" aria-hidden="true">{cells}</div>'


def _result(run: PackRun) -> str:
    v = run.verdict
    if v is None:
        return _state(_STATE_CLASS.get(run.checks_state, ""), run.checks_state)
    span = v.floor.value if v.floor is v.ceiling else f"{v.floor.value} to {v.ceiling.value}"
    more = "" if v.complete else '<br><span class="muted">some clients unclear</span>'
    return _state(_VERDICT_CLASS[v.floor], span) + _range(run) + more


def _detail(run: PackRun) -> str:
    if run.verdict is not None:
        by: dict[Verdict, list[str]] = {}
        for peer, verdict in run.verdict.per_peer.items():
            by.setdefault(verdict, []).append(peer)
        return "<br>".join(
            f"{_t(v.value)}: {_t(', '.join(by[v]))}" for v in reversed(Verdict) if v in by
        )
    outcomes = [c.outcome for c in run.checks]
    return ", ".join(f"{outcomes.count(o)} {o.value}" for o in Outcome if o in outcomes)


def _results(report: Report) -> str:
    """Runs that say something; _gaps has the others."""
    rows = [
        (f"<code>{_t(r.target)}</code>", _t(r.pack), _result(r), _detail(r))
        for r in report.runs
        if r.error is None and not r.unassessed
    ]
    return _table(("Target", "Pack", "Result", "Clients or checks"), rows) if rows else ""


def _classical(report: Report) -> str:
    rows = [
        (f"<code>{_t(u.target)}</code>", *map(_t, (u.family.value, u.role.value, u.algorithm)))
        for u in report.classical
    ]
    if not rows:
        return ""
    return (
        "<p>RSA, elliptic curves and finite-field Diffie-Hellman that the targets used, accepted"
        " or listed. A large quantum computer breaks all of them.</p>\n"
        + _table(("Target", "Family", "Used as", "Algorithm"), rows)
    )


def _evidence(e: Evidence) -> str:
    data = json.dumps(e.data, indent=2, ensure_ascii=False)
    css = _STATE_CLASS.get(e.outcome.value, "")
    artifact = f"<br>artifact sha256 {_t(e.artifact_sha256)}" if e.artifact_sha256 else ""
    return (
        f"<details><summary>{_state(css, e.outcome.value)} {_t(e.summary)}</summary>\n"
        f'<p class="muted">{_t(e.kind.value)} by {_t(e.engine)}, {_utc(e.observed_at)}'
        f"{artifact}</p>\n<pre>{_t(data)}</pre>\n</details>\n"
    )


def _finding(f: Finding) -> str:
    reason = f"<p>{_t(f.reason)}</p>\n" if f.reason else ""
    return (
        f"<h4>Client {_t(f.peer_profile)}: {_state(_VERDICT_CLASS[f.verdict], f.verdict.value)}"
        f"</h4>\n{reason}" + "".join(map(_evidence, f.evidence))
    )


def _all_evidence(report: Report) -> str:
    return "".join(
        f"<h3>{_t(r.target)}, {_t(r.pack)} {_t(r.pack_version)}</h3>\n"
        + "".join(map(_finding, r.findings))
        + "".join(map(_evidence, r.checks))
        for r in report.runs
        if r.error is None
    )


def _reproduction(report: Report) -> str:
    r = report.reproduction
    if r is None:
        return ""
    packs = {x.pack: x.pack_version for x in report.runs}
    versions = ", ".join(f"{name} {version}" for name, version in sorted(packs.items()))
    return (
        f"<pre>{_t(r.command(scoped=report.scope is not None))}</pre>\n<dl>\n"
        f"<dt>Packs run</dt><dd>{_t(versions)}</dd>\n"
        f"<dt>Python</dt><dd>{_t(r.python)}</dd>\n"
        f"<dt>System</dt><dd>{_t(r.platform)}</dd>\n</dl>\n"
        "<p>Each piece of evidence names the engine that produced it. Targets change, so the same"
        " command can give another answer later.</p>\n"
    )


def _legend() -> str:
    return _table(
        ("Verdict", "Meaning"),
        ((_state(_VERDICT_CLASS[v], v.value), _t(text)) for v, text in _MEANING.items()),
    ) + (
        "<p>A range such as supported to negotiated gives the worst and the best result among the"
        " clients. Passed and failed are the checks of one pack: a certificate check can pass on"
        " a certificate that is not post-quantum.</p>\n"
    )


def _scan_sections(report: Report) -> str:
    return "".join(
        (
            _section("Vulnerabilities", _vulnerabilities(report)),
            _section("Results", _results(report)),
            _section("Not assessed", _gaps(report)),
            _section("Classical cryptography to replace", _classical(report)),
            _section("What the verdicts mean", _legend()),
            _section("Evidence", _all_evidence(report)),
            _section("Run it again", _reproduction(report)),
        )
    )


def _page(title: str, body: str) -> str:
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_POLICY}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f"<title>{_t(title)}</title>\n"
        f"<style>{_STYLE}</style>\n</head>\n<body>\n{body}</body>\n</html>\n"
    )


def to_html(report: Report) -> str:
    return _page(
        f"PQLatte scan report, {_utc(report.started_at)}",
        f"{_header(report)}<main>\n{_scan_sections(report)}</main>\n",
    )


# --- claims -------------------------------------------------------------------


def _claims_header(report: ClaimsReport) -> str:
    facts = [
        ("Claims", report.name),
        ("Claims file", f"sha256 {report.claims_sha256}"),
        ("Started", _utc(report.started_at)),
        ("Finished", _utc(report.finished_at)),
        *((v.value.capitalize(), report.count(v)) for v in ClaimVerdict),
        ("Tool", f"{report.tool} {report.tool_version}"),
    ]
    if report.scan is not None and report.scan.scope is not None:
        scope = report.scan.scope
        facts.append(("Authorized by scope", f"{scope.name}, sha256 {scope.sha256}"))
    rows = "".join(f"<dt>{name}</dt><dd>{_t(value)}</dd>\n" for name, value in facts)
    return f"<header>\n<h1>PQLatte claims report</h1>\n<dl>\n{rows}</dl>\n</header>\n"


def _claim(r: ClaimResult) -> str:
    c = r.claim
    source = f'<p class="muted">Source: {_t(c.source)}</p>\n' if c.source else ""
    tested = f"{c.check.value} on {c.target}" if c.check else ""
    facts = (("Check", tested), ("Not covered", r.limits), ("Repeat", r.repeat))
    rows = "".join(f"<dt>{name}</dt><dd>{_t(value)}</dd>\n" for name, value in facts if value)
    return (
        f"<article>\n<h3>{_t(c.id)}: {_state(_CLAIM_CLASS[r.verdict], r.verdict.value)}</h3>\n"
        f"<blockquote>{_t(c.says)}</blockquote>\n{source}<p>{_t(r.reason)}</p>\n"
        + (f"<dl>\n{rows}</dl>\n" if rows else "")
        + "".join(map(_evidence, r.evidence))
        + "</article>\n"
    )


def claims_to_html(report: ClaimsReport) -> str:
    """The claims with their evidence first, then the scan they rest on."""
    order = (
        ClaimVerdict.REFUTED,
        ClaimVerdict.INCONCLUSIVE,
        ClaimVerdict.CONFIRMED,
        ClaimVerdict.NOT_TESTABLE,
    )
    claims = "".join(map(_claim, sorted(report.results, key=lambda r: order.index(r.verdict))))
    note = (
        "<p>A verdict is about this target on this day. Confirmed means that everything the check"
        " looks at was seen, and each claim says what that leaves out. Inconclusive is not a"
        " pass.</p>\n"
    )
    scan = _scan_sections(report.scan) if report.scan is not None else ""
    return _page(
        f"PQLatte claims report, {_utc(report.started_at)}",
        f"{_claims_header(report)}<main>\n{_section('Claims', note + claims)}{scan}</main>\n",
    )
