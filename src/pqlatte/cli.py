"""Command-line entry point."""

import hashlib
import json
import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from pqlatte import __version__, bench, packs, recheck, schemas, signing, targets
from pqlatte.cbom import to_cbom
from pqlatte.claim_checks import RULES, ClaimsReport, ClaimVerdict, check_claims
from pqlatte.claims import ClaimsError, load_claims
from pqlatte.discovery import MAX_HOSTS, Discovery, Kind, discover, read_names
from pqlatte.documents import FORMATS, DocumentError
from pqlatte.documents import read as read_document
from pqlatte.drafts import draft as draft_claims
from pqlatte.drafts import to_toml as drafts_to_toml
from pqlatte.engines import EngineUnavailable
from pqlatte.formats import explain
from pqlatte.html_report import claims_to_html, to_html
from pqlatte.report import Report, to_sarif
from pqlatte.scan import plan_scan, run_scan
from pqlatte.scope import LoadedScope, ScopeError, load_scope
from pqlatte.text import visible
from pqlatte.verdict import Verdict

# Exit codes of `pqlatte scan`; a refuted claim is "below" what was promised.
EXIT_PACK_ERROR = 2
EXIT_BELOW_THRESHOLD = 3
EXIT_VULNERABLE = 4
EXIT_UNASSESSED = 5
EXIT_BAD_SIGNATURE = 3  # of `pqlatte verify`

ENV_PASSPHRASE = "PQLATTE_KEY_PASSPHRASE"  # noqa: S105 - its name, not its value

NO_SCOPE = (
    "network targets need --scope FILE (or $PQLATTE_SCOPE): a TOML list of what you are "
    "authorized to test, see the README"
)

app = typer.Typer(
    name="pqlatte",
    help="Offensive PQC verification: attack packs + evidence-backed verdicts.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"pqlatte {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = False,
) -> None:
    """PQLatte command line."""


packs_app = typer.Typer(help="Inspect installed attack packs.", no_args_is_help=True)
app.add_typer(packs_app, name="packs")


@packs_app.command("list")
def packs_list() -> None:
    """List discovered attack packs and any that failed to load."""
    reg = packs.load_packs()
    if not reg.packs and not reg.errors:
        typer.echo("no attack packs installed")
        return
    for name, cls in sorted(reg.packs.items()):
        info = cls.info
        surfaces = ",".join(sorted(s.value for s in info.surfaces))
        typer.echo(f"{name}\t{info.version}\t{surfaces}\t{info.summary}")
    for name, err in sorted(reg.errors.items()):
        typer.echo(f"{name}\tERROR\t{err}", err=True)
    if reg.errors:
        raise typer.Exit(code=1)


@packs_app.command("show")
def packs_show(name: str) -> None:
    """Show details about a pack."""
    reg = packs.load_packs()
    cls = reg.packs.get(name)
    if cls is None:
        why = reg.errors.get(name, "not installed")
        typer.echo(f"{name}: {why}", err=True)
        raise typer.Exit(code=2)

    info = cls.info
    typer.echo(f"name: {info.name}")
    typer.echo(f"version: {info.version}")
    surfaces = ",".join(sorted(s.value for s in info.surfaces))
    typer.echo(f"surfaces: {surfaces}")
    typer.echo(f"summary: {info.summary}")

    default_profiles = ",".join(cls.default_profiles)
    typer.echo(f"default peer profiles: {default_profiles}")

    if not info.surfaces <= packs.LIBRARY_SURFACES.keys():
        port = "" if cls.default_port is None else f", default port {cls.default_port}"
        typer.echo(f"needs scope permission: {cls.activity.value}{port}")

    if cls.opt_in:
        typer.echo("opt-in: runs only with --pack")

    if info.references:
        typer.echo("references:")
        for ref in info.references:
            typer.echo(f"  {ref}")


class Format(StrEnum):
    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"
    CBOM = "cbom"
    HTML = "html"


def _row(*fields: object) -> str:
    """One line: fields cannot add a tab or a line of their own."""
    return "\t".join(map(visible, fields))


def _classical(report: Report) -> list[str]:
    """One line per target and family: what a PQ migration has to replace there."""
    grouped: dict[tuple[str, str], dict[str, list[str]]] = {}
    for u in report.classical:
        roles = grouped.setdefault((u.target, u.family.value), {})
        roles.setdefault(u.role.value, []).append(u.algorithm)
    return [
        _row(
            target,
            "classical",
            family,
            "; ".join(f"{role}: {', '.join(names)}" for role, names in roles.items()),
        )
        for (target, family), roles in grouped.items()
    ]


def _text(report: Report) -> str:
    lines = []
    for r in report.runs:
        v = r.verdict
        if r.error is not None:
            lines.append(_row(r.target, r.pack, "ERROR", r.error))
        elif v is not None:
            span = f"{v.floor.value}..{v.ceiling.value}" + ("" if v.complete else " (incomplete)")
            peers = ",".join(f"{p}={x.value}" for p, x in sorted(v.per_peer.items()))
            lines.append(_row(r.target, r.pack, span, peers))
        if r.checks:
            checks = " | ".join(c.summary for c in r.checks)
            lines.append(_row(r.target, r.pack, r.checks_state, checks))
        lines += [
            _row(r.target, r.pack, "VULNERABLE", f"{x.severity.value}: {x.title}")
            for x in r.vulnerabilities
        ]
    lines += _classical(report)
    lines += [_row(x.target, x.pack, "SKIPPED", x.reason) for x in report.skipped]
    return "\n".join(lines) + "\n"


def _render(report: Report, fmt: Format, infos: dict[str, packs.PackInfo]) -> str:
    if fmt is Format.JSON:
        return report.to_json()
    if fmt is Format.SARIF:
        summaries = {n: i.summary for n, i in infos.items()}
        return json.dumps(to_sarif(report, summaries), indent=2) + "\n"
    if fmt is Format.CBOM:
        surfaces = {n: i.surfaces for n, i in infos.items()}
        return json.dumps(to_cbom(report, surfaces), indent=2) + "\n"
    if fmt is Format.HTML:
        return to_html(report)
    return _text(report)


def _save(path: Path, text: str) -> None:
    """Readable by the owner only, like the audit log: a report names targets and holes.

    A file that is already there keeps its permissions.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(text)


def _write(
    report: Report, fmt: Format, output: Path | None, infos: dict[str, packs.PackInfo]
) -> None:
    rendered = _render(report, fmt, infos)
    if output is None:
        typer.echo(rendered, nl=False)
        return
    _save(output, rendered)
    if fmt is not Format.TEXT:
        typer.echo(_text(report), nl=False, err=True)


def _select(names: list[str] | None) -> dict[str, type[packs.AttackPack]]:
    """The named packs, or every installed one that is not opt-in."""
    reg = packs.load_packs()
    names = names or sorted(n for n, c in reg.packs.items() if not c.opt_in)
    for name in names:
        if name not in reg.packs:
            why = reg.errors.get(name, "not installed")
            raise typer.BadParameter(f"{name}: {why}", param_hint="--pack")
    if not names:
        raise typer.BadParameter("no attack packs installed", param_hint="--pack")
    return {n: reg.packs[n] for n in names}


def _check_targets(names: list[str], selected: dict[str, type[packs.AttackPack]]) -> None:
    for target in names:
        if not any(c.accepts(target) for c in selected.values()):
            raise typer.BadParameter(
                f"no selected pack accepts {target!r} "
                " (library packs take harness:<command> or sig-harness:<command>)",
                param_hint="TARGETS",
            )


def _load_scope(path: Path | None, names: list[str]) -> LoadedScope | None:
    if path is None:
        if not all(targets.is_harness(t) for t in names):
            raise typer.BadParameter(NO_SCOPE, param_hint="--scope")
        return None
    try:
        return load_scope(path)
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scope") from None


Targets = Annotated[
    list[str],
    typer.Argument(metavar="TARGETS", help="host, host:port, [v6]:port or smtp://host:port"),
]
OptionalTargets = Annotated[
    list[str] | None,
    typer.Argument(metavar="[TARGETS]", help="As in scope check. Not needed with --found."),
]
PackOption = Annotated[
    list[str] | None,
    typer.Option("--pack", "-p", help="Pack to run (repeat); default all but opt-in."),
]
ScopeOption = Annotated[
    Path | None,
    typer.Option(
        "--scope",
        "-s",
        envvar="PQLATTE_SCOPE",
        help="TOML file of authorized targets; required for network targets.",
    ),
]

FormatOption = Annotated[Format, typer.Option("--format", "-f")]
OutputOption = Annotated[
    Path | None, typer.Option("--output", "-o", help="Write the report here, not stdout.")
]

scope_app = typer.Typer(help="Work with scope files.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")


@scope_app.command("check")
def scope_check(names: Targets, scope: ScopeOption = None, pack: PackOption = None) -> None:
    """Show what a scan would be allowed to do, without connecting to any target.

    Exit codes: 0 the scan would run, 2 it would be refused.
    """
    selected = _select(pack)
    _check_targets(names, selected)
    loaded = _load_scope(scope, names)
    plan = plan_scan(names, selected, loaded.scope if loaded else None, explicit=bool(pack))
    for target, name in plan.runs:
        typer.echo(f"{target}\t{name}\tallowed")
    for state, items in (("skipped", plan.skipped), ("refused", plan.refused)):
        for x in items:
            typer.echo(f"{x.target}\t{x.pack}\t{state}\t{x.reason}")
    if plan.refused:
        raise typer.Exit(code=2)


def _found(path: Path) -> dict[str, packs.Surface]:
    """The services in the output of `pqlatte discover` that a scan can test."""
    try:
        found = Discovery.model_validate_json(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(
            f"not from pqlatte discover: {explain(exc)}", param_hint="--found"
        ) from None
    surfaces = {Kind.TLS: packs.Surface.TLS, Kind.SSH: packs.Surface.SSH}
    return {s.target: surfaces[s.kind] for s in found.services if s.kind in surfaces}


def _only(
    names: list[str], found: dict[str, packs.Surface], selected: dict[str, type[packs.AttackPack]]
) -> dict[str, set[str]]:
    """Every selected pack for a target the user typed, those that fit for one that was found."""
    return {
        t: {n for n, c in selected.items() if t in names or found[t] in c.info.surfaces}
        for t in (*names, *found)
    }


@app.command()
def scan(  # noqa: PLR0913, PLR0917 - typer maps each option to a parameter
    names: OptionalTargets = None,
    scope: ScopeOption = None,
    pack: PackOption = None,
    peer: Annotated[
        list[str] | None,
        typer.Option("--peer", help="Peer profile (repeat); default the pack's own set."),
    ] = None,
    timeout: Annotated[float, typer.Option(min=0.1, help="Per-handshake timeout, s.")] = 10.0,
    fmt: FormatOption = Format.TEXT,
    output: OutputOption = None,
    fail_under: Annotated[
        Verdict | None,
        typer.Option(help="Exit 3 if any target's floor is below this or incomplete."),
    ] = None,
    found: Annotated[
        Path | None,
        typer.Option("--found", help="Also scan what `pqlatte discover -f json` wrote here."),
    ] = None,
) -> None:
    """Run attack packs against targets and report evidence-backed verdicts.

    Exit codes: 0 ok, 2 refused by the scope or a pack failed, 3 a target is
    below --fail-under, 4 a vulnerability was found, 5 a target could not be
    assessed at all. The first that applies wins, in the order 2, 4, 3, 5.
    """
    if fail_under is Verdict.INCONCLUSIVE:
        raise typer.BadParameter("inconclusive is not a threshold", param_hint="--fail-under")
    selected = _select(pack)
    typed = names or []
    services = _found(found) if found else {}
    everything = list(dict.fromkeys([*typed, *services]))
    if not everything:
        raise typer.BadParameter("nothing to scan", param_hint="--found" if found else "TARGETS")
    _check_targets(everything, selected)
    loaded = _load_scope(scope, everything)
    only = _only(typed, services, selected) if found else None
    try:
        report = run_scan(
            everything, selected, peer, timeout, scope=loaded, explicit=bool(pack), only=only
        )
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scope") from None
    except OSError as exc:  # packs keep their own errors, so this is the audit log
        raise typer.BadParameter(
            f"cannot write the audit log: {exc}", param_hint="--scope"
        ) from None
    _write(report, fmt, output, {n: c.info for n, c in selected.items()})

    if report.errors:
        raise typer.Exit(code=EXIT_PACK_ERROR)
    if report.vulnerabilities:
        raise typer.Exit(code=EXIT_VULNERABLE)
    if fail_under is not None and any(r.below(fail_under) for r in report.runs):
        raise typer.Exit(code=EXIT_BELOW_THRESHOLD)
    if report.unassessed(explicit=bool(pack)):
        raise typer.Exit(code=EXIT_UNASSESSED)


class DiscoverFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def _discovery_text(found: Discovery) -> str:
    rows = [_row(s.target, s.kind.value, s.detail, s.source) for s in found.services]
    rows += [_row(name, "not covered by the scope") for name in found.not_covered]
    rows += [_row(name, "does not resolve") for name in found.unresolved]
    rows += [_row("INCOMPLETE", why) for why in found.incomplete]
    return "".join(f"{row}\n" for row in rows)


@app.command("discover")
def discover_(  # noqa: PLR0913, PLR0917 - typer maps each option to a parameter
    scope: ScopeOption = None,
    names: Annotated[
        Path | None,
        typer.Option(help="File with one name per line, - for stdin, as from subfinder."),
    ] = None,
    ct: Annotated[
        bool,
        typer.Option("--ct", help="Ask crt.sh for names. It learns which domains you look at."),
    ] = False,
    guess: Annotated[bool, typer.Option(help="Try names such as mail and vpn in DNS.")] = True,
    max_hosts: Annotated[int, typer.Option(min=1)] = MAX_HOSTS,
    timeout: Annotated[float, typer.Option(min=0.1, help="Per connection, s.")] = 5.0,
    fmt: Annotated[DiscoverFormat, typer.Option("--format", "-f")] = DiscoverFormat.TEXT,
    output: OutputOption = None,
) -> None:
    """Find what answers with TLS, STARTTLS or SSH among the hosts and ports of the scope.

    Subdomains are looked for only where the scope says subdomains = true. Pass the JSON
    output to `pqlatte scan --found`.

    Exit codes: 0 done, 2 bad arguments or refused, 5 nothing to scan was found, or
    something was left out.
    """
    if scope is None:
        raise typer.BadParameter(NO_SCOPE, param_hint="--scope")
    try:
        loaded = load_scope(scope)
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scope") from None
    listed: list[str] = []
    if names is not None:
        raw = sys.stdin.buffer.read() if str(names) == "-" else _read(names, "--names")
        listed = read_names(raw.decode("utf-8", errors="replace"))
    try:
        result = discover(
            loaded, listed, guess=guess, ct=ct, max_hosts=max_hosts, timeout_s=timeout
        )
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scope") from None
    except EngineUnavailable as exc:
        raise typer.BadParameter(str(exc)) from None
    except OSError as exc:
        raise typer.BadParameter(
            f"cannot write the audit log: {exc}", param_hint="--scope"
        ) from None
    text = _discovery_text(result)
    if output is None:
        typer.echo(text if fmt is DiscoverFormat.TEXT else result.to_json(), nl=False)
    else:
        _save(output, text if fmt is DiscoverFormat.TEXT else result.to_json())
        if fmt is not DiscoverFormat.TEXT:
            typer.echo(text, nl=False, err=True)
    useful = any(s.kind in {Kind.TLS, Kind.SSH} for s in result.services)
    if result.incomplete or not useful:
        raise typer.Exit(code=EXIT_UNASSESSED)


@app.command("report")
def report_(
    source: Annotated[
        Path, typer.Argument(metavar="FILE", help="A report saved with --format json.")
    ],
    fmt: FormatOption = Format.HTML,
    output: OutputOption = None,
) -> None:
    """Show a saved JSON report in another format, without scanning again.

    Exit codes: 0 converted, 2 not a readable report. What the scan found does
    not change the code.
    """
    try:
        report = Report.model_validate_json(source.read_bytes())
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(
            f"not a PQLatte JSON report: {explain(exc)}", param_hint="FILE"
        ) from None
    _write(report, fmt, output, {n: c.info for n, c in packs.load_packs().packs.items()})


class ClaimsFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    HTML = "html"


ClaimsFormatOption = Annotated[ClaimsFormat, typer.Option("--format", "-f")]

claims_app = typer.Typer(help="Check what a vendor claims.", no_args_is_help=True)
app.add_typer(claims_app, name="claims")


@claims_app.command("list")
def claims_list() -> None:
    """List the checks a claim can name, with the protocols and the pack behind each."""
    for check, rule in RULES.items():
        measured = ", ".join(f"{p}: {c.info.name}" for p, c in rule.packs.items())
        typer.echo(_row(check.value, measured, rule.summary))


def _claims_text(report: ClaimsReport) -> str:
    rows = [
        _row(r.claim.id, r.verdict.value, r.claim.target or "-", r.reason) for r in report.results
    ]
    return "\n".join(rows) + "\n"


def _write_claims(report: ClaimsReport, fmt: ClaimsFormat, output: Path | None) -> None:
    render = {
        ClaimsFormat.TEXT: _claims_text,
        ClaimsFormat.JSON: ClaimsReport.to_json,
        ClaimsFormat.HTML: claims_to_html,
    }
    rendered = render[fmt](report)
    if output is None:
        typer.echo(rendered, nl=False)
        return
    _save(output, rendered)
    if fmt is not ClaimsFormat.TEXT:
        typer.echo(_claims_text(report), nl=False, err=True)


@claims_app.command("draft")
def claims_draft(
    files: Annotated[
        list[Path], typer.Argument(metavar="FILES", help=f"Documents: {', '.join(FORMATS)}.")
    ],
    target: Annotated[
        str | None, typer.Option(help="Server that the claims are about. Without it: no checks.")
    ] = None,
    name: Annotated[str | None, typer.Option(help="Name of the claims file.")] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="File to create; it must not exist.")
    ] = None,
) -> None:
    """Draft a claims file from a vendor's documents in English, offline.

    Fixed rules pick the sentences and suggest checks. They miss claims and misread some, so
    `claims check` refuses the draft until you have reviewed it. Nothing is connected.

    Exit codes: 0 drafted, 2 a document cannot be read, 5 pages without text or no claim.
    """
    if target is not None:
        try:
            if targets.is_harness(target):
                raise ValueError("a claim is about a server")
            targets.parse_target(target, 1)
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="--target") from None
    documents = []
    for path in files:
        data = _read(path, "FILES")
        try:
            documents.append((read_document(data, path.name), hashlib.sha256(data).hexdigest()))
        except DocumentError as exc:
            raise typer.BadParameter(f"{path}: {exc}", param_hint="FILES") from None
    drafts = draft_claims(documents)
    title = name or f"Drafted from {', '.join(f.name for f in files)}"
    text = drafts_to_toml(drafts, title, target)
    if output is None:
        typer.echo(text, nl=False)
    else:
        _create(output, text.encode(), 0o600)
    checks = sum(1 for item in drafts.claims if item.reading.check)
    typer.echo(
        f"{drafts.sentences} sentences read: {len(drafts.claims)} claims, {checks} of them with"
        f" a suggested check, and {len(drafts.unmatched)} sentences that no rule fits",
        err=True,
    )
    unread = [f"{d.name}, {place}" for d, _ in documents for place in d.unread]
    if unread:
        shown = ", ".join(unread[:10]) + (f" and {len(unread) - 10} more" * (len(unread) > 10))
        typer.echo(f"no text, not read: {shown}", err=True)
    if unread or not drafts.claims:
        raise typer.Exit(code=EXIT_UNASSESSED)


@claims_app.command("check")
def claims_check(
    source: Annotated[
        Path, typer.Argument(metavar="FILE", help="TOML file of claims, see examples/claims.toml.")
    ],
    scope: ScopeOption = None,
    timeout: Annotated[float, typer.Option(min=0.1, help="Per-handshake timeout, s.")] = 10.0,
    fmt: ClaimsFormatOption = ClaimsFormat.TEXT,
    output: OutputOption = None,
) -> None:
    """Test each claim in a file: confirmed, refuted, inconclusive or not testable.

    Exit codes: 0 no claim was refuted and every testable one was decided, 2
    refused by the scope or a pack failed, 3 a claim was refuted, 5 a claim is
    inconclusive. The first that applies wins, in the order 2, 3, 5.
    """
    try:
        claims = load_claims(source)
    except ClaimsError as exc:
        raise typer.BadParameter(str(exc), param_hint="FILE") from None
    loaded = _load_scope(scope, [c.target for c in claims.file.claim if c.target])
    try:
        report = check_claims(claims, loaded, timeout)
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scope") from None
    except OSError as exc:  # as in scan
        raise typer.BadParameter(
            f"cannot write the audit log: {exc}", param_hint="--scope"
        ) from None
    _write_claims(report, fmt, output)

    if report.scan is not None and report.scan.errors:
        raise typer.Exit(code=EXIT_PACK_ERROR)
    if report.count(ClaimVerdict.REFUTED):
        raise typer.Exit(code=EXIT_BELOW_THRESHOLD)
    if report.count(ClaimVerdict.INCONCLUSIVE):
        raise typer.Exit(code=EXIT_UNASSESSED)


@claims_app.command("report")
def claims_report(
    source: Annotated[
        Path, typer.Argument(metavar="FILE", help="Claims checked with --format json.")
    ],
    fmt: ClaimsFormatOption = ClaimsFormat.HTML,
    output: OutputOption = None,
) -> None:
    """Show a saved claims report in another format, without connecting again.

    Exit codes: 0 converted, 2 not a readable claims report.
    """
    try:
        report = ClaimsReport.model_validate_json(source.read_bytes())
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(
            f"not a claims report: {explain(exc)}", param_hint="FILE"
        ) from None
    _write_claims(report, fmt, output)


def _read(path: Path, hint: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise typer.BadParameter(f"cannot read {path}: {exc.strerror}", param_hint=hint) from None


def _create(path: Path, data: bytes, mode: int) -> None:
    """Write a file that must not exist yet: a lost key or signature does not come back."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except OSError as exc:
        raise typer.BadParameter(f"cannot create {path}: {exc.strerror}") from None
    with os.fdopen(fd, "wb") as file:
        file.write(data)


@app.command()
def keygen(
    path: Annotated[
        Path, typer.Argument(metavar="FILE", help="Private key; FILE.pub gets the public one.")
    ],
) -> None:
    """Make a key for signing reports: Ed25519 and ML-DSA-65 in one file.

    Asks for a passphrase, or takes it from $PQLATTE_KEY_PASSPHRASE. An empty one leaves
    the key unencrypted. Existing files are never replaced.
    """
    public = path.with_name(path.name + ".pub")
    for file in (path, public):
        if file.exists():
            raise typer.BadParameter(f"{file} exists already", param_hint="FILE")
    passphrase = os.environ.get(ENV_PASSPHRASE)
    if passphrase is None:
        passphrase = typer.prompt(
            "Passphrase (empty for none)",
            default="",
            show_default=False,
            hide_input=True,
            confirmation_prompt=True,
        )
    try:
        keys = signing.PrivateKeys.generate()
    except signing.SigningError as exc:
        raise typer.BadParameter(str(exc)) from None
    _create(path, keys.to_pem(passphrase.encode()), 0o600)
    _create(public, keys.public.to_pem(), 0o644)
    typer.echo(_row(public, keys.public.fingerprint))


@app.command("sign")
def sign_(
    source: Annotated[Path, typer.Argument(metavar="FILE", help="A report in any format.")],
    key: Annotated[Path, typer.Option("--key", "-k", help="Private key from keygen.")],
    signer: Annotated[
        str | None, typer.Option(help="Your name, for the reader. It proves nothing.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Default: FILE.sig.")
    ] = None,
) -> None:
    """Sign a report. The report stays as it is, the signature goes into FILE.sig.

    A second person signs the same report into a file of their own, with -o. Takes the
    passphrase from $PQLATTE_KEY_PASSPHRASE or asks for it. Existing files are never
    replaced.
    """
    pem = _read(key, "--key")
    passphrase = None
    if signing.is_encrypted(pem):
        passphrase = os.environ.get(ENV_PASSPHRASE)
        if passphrase is None:
            passphrase = typer.prompt("Passphrase", hide_input=True)
    try:
        keys = signing.PrivateKeys.from_pem(pem, passphrase.encode() if passphrase else None)
    except signing.SigningError as exc:
        raise typer.BadParameter(str(exc), param_hint="--key") from None
    text = signing.sign(_read(source, "FILE"), source.name, keys, signer)
    target = output or source.with_name(source.name + signing.SUFFIX)
    _create(target, text.encode(), 0o600)
    typer.echo(_row(target, keys.public.fingerprint))


@app.command()
def verify(
    source: Annotated[Path, typer.Argument(metavar="FILE", help="The report.")],
    key: Annotated[
        Path, typer.Option("--key", "-k", help="The signer's public key, got from the signer.")
    ],
    signature: Annotated[
        Path | None, typer.Option("--signature", "-s", help="Default: FILE.sig.")
    ] = None,
) -> None:
    """Check who signed a report, that nobody changed it, and that its verdicts follow
    from its evidence.

    Exit codes: 0 all of it is right, 2 a file cannot be read, 3 the signature is wrong or
    a verdict does not follow or lacks its evidence, 5 the same, but another version of PQLatte
    made it. HTML and other formats have no evidence to judge again: 0 says that the
    signature is right.
    """
    path = signature or source.with_name(source.name + signing.SUFFIX)
    data, made = _read(source, "FILE"), _read(path, "--signature")
    try:
        keys = signing.PublicKeys.from_pem(_read(key, "--key"))
    except signing.SigningError as exc:
        raise typer.BadParameter(str(exc), param_hint="--key") from None
    try:
        signed = signing.verify(data, made, keys)
    except signing.SigningError as exc:
        typer.echo(_row(source, "BAD SIGNATURE", exc))
        raise typer.Exit(code=EXIT_BAD_SIGNATURE) from None
    who = f"by {signed.signer}, " if signed.signer else ""
    when = signed.signed_at.strftime("%Y-%m-%d %H:%M UTC")
    typer.echo(_row(source, "signed", f"{who}{when} by the signer's clock", keys.fingerprint))

    try:
        report = recheck.load(data)
    except recheck.Unreadable as exc:
        made_by, wrong = exc.tool_version, [f"not a valid report: {exc}"]
    else:
        if report is None:
            typer.echo(_row(source, "not judged again", "only JSON reports have the evidence"))
            return
        made_by, wrong = report.tool_version, recheck.problems(report)
    if not wrong:
        typer.echo(_row(source, "consistent", "the verdicts follow from the evidence"))
        return
    for problem in wrong:
        typer.echo(_row(source, "INCONSISTENT", problem))
    if made_by != __version__:
        typer.echo(_row(source, f"made by {made_by}, judged again by {__version__}"))
        raise typer.Exit(code=EXIT_UNASSESSED)
    raise typer.Exit(code=EXIT_BAD_SIGNATURE)


@app.command("schema")
def schema_(
    name: Annotated[
        schemas.Name,
        typer.Argument(
            help="The command that wrote the JSON file, or evidence: what the built-in packs put"
            " into the data of a scan's evidence."
        ),
    ],
) -> None:
    """Print the JSON Schema of the files that a command writes with --format json."""
    typer.echo(schemas.text(name), nl=False)


class BenchFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


@app.command("bench")
def bench_(  # noqa: PLR0913, PLR0917 - typer maps each option to a parameter
    names: Annotated[
        list[str],
        typer.Argument(metavar="TARGETS", help="harness:<command> or sig-harness:<command>"),
    ],
    sets: Annotated[
        list[str] | None,
        typer.Option("--set", help="Parameter set, e.g. 768 (repeat); default all."),
    ] = None,
    seconds: Annotated[float, typer.Option(min=0, help="Time per operation, s.")] = 1.0,
    timeout: Annotated[float, typer.Option(min=0.1, help="For one answer, s.")] = 60.0,
    fmt: Annotated[BenchFormat, typer.Option("--format", "-f")] = BenchFormat.TEXT,
    output: OutputOption = None,
) -> None:
    """Measure libraries: time per operation, CPU, memory and sizes.

    Exit codes: 0 measured, 2 a harness did not start or a wrong option,
    5 something could not be measured.
    """
    try:
        result = bench.run(names, sets, seconds, timeout)
    except (bench.EngineUnavailable, bench.HarnessError, ValueError) as exc:
        raise typer.BadParameter(str(exc), param_hint="TARGETS") from None
    text = bench.to_text(result)
    rendered = text if fmt is BenchFormat.TEXT else result.to_json()
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        _save(output, rendered)
    if any(r.note for r in result.results):
        raise typer.Exit(code=EXIT_UNASSESSED)
