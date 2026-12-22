"""Command-line entry point."""

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from pqlatte import __version__, packs
from pqlatte.cbom import to_cbom
from pqlatte.report import Report, to_sarif
from pqlatte.scan import run_scan
from pqlatte.verdict import Verdict

# Exit codes of `pqlatte scan`.
EXIT_PACK_ERROR = 2
EXIT_BELOW_THRESHOLD = 3
EXIT_VULNERABLE = 4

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


def _text(report: Report) -> str:
    lines = []
    for r in report.runs:
        v = r.verdict
        if r.error is not None:
            lines.append(f"{r.target}\t{r.pack}\tERROR\t{r.error}")
        elif v is not None:
            span = f"{v.floor.value}..{v.ceiling.value}" + ("" if v.complete else " (incomplete)")
            peers = ",".join(f"{p}={x.value}" for p, x in sorted(v.per_peer.items()))
            lines.append(f"{r.target}\t{r.pack}\t{span}\t{peers}")
        else:
            state = r.checks_state
            lines.append(
                f"{r.target}\t{r.pack}\t{state}\t" + " | ".join(c.summary for c in r.checks)
            )
        lines += [
            f"{r.target}\t{r.pack}\tVULNERABLE\t{x.severity.value}: {x.title}"
            for x in r.vulnerabilities
        ]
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
    return _text(report)


@app.command()
def scan(  # noqa: PLR0913, PLR0917 - typer maps each option to a parameter
    targets: Annotated[list[str], typer.Argument(help="host, host:port or [v6]:port")],
    pack: Annotated[
        list[str] | None,
        typer.Option("--pack", "-p", help="Pack to run (repeat); default all but opt-in."),
    ] = None,
    peer: Annotated[
        list[str] | None,
        typer.Option("--peer", help="Peer profile (repeat); default the pack's own set."),
    ] = None,
    timeout: Annotated[float, typer.Option(min=0.1, help="Per-handshake timeout, s.")] = 10.0,
    fmt: Annotated[Format, typer.Option("--format", "-f")] = Format.TEXT,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report here, not stdout.")
    ] = None,
    fail_under: Annotated[
        Verdict | None,
        typer.Option(help="Exit 3 if any target's floor is below this or incomplete."),
    ] = None,
) -> None:
    """Run attack packs against targets and report evidence-backed verdicts.

    Exit codes: 0 ok, 2 a pack failed, 3 a target is below --fail-under,
    4 a vulnerability was found. The first that applies wins, in the order 2, 4, 3.
    """
    if fail_under is Verdict.INCONCLUSIVE:
        raise typer.BadParameter("inconclusive is not a threshold", param_hint="--fail-under")
    reg = packs.load_packs()
    names = pack or sorted(n for n, c in reg.packs.items() if not c.opt_in)
    for name in names:
        if name not in reg.packs:
            why = reg.errors.get(name, "not installed")
            raise typer.BadParameter(f"{name}: {why}", param_hint="--pack")
    if not names:
        raise typer.BadParameter("no attack packs installed", param_hint="--pack")
    selected = {n: reg.packs[n] for n in names}
    for target in targets:
        if not any(c.accepts(target) for c in selected.values()):
            raise typer.BadParameter(
                f"no selected pack accepts {target!r} (library packs take harness:<command>)",
                param_hint="TARGETS",
            )

    report = run_scan(targets, selected, peer, timeout)
    rendered = _render(report, fmt, {n: c.info for n, c in selected.items()})
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        output.write_text(rendered, encoding="utf-8")
        if fmt is not Format.TEXT:
            typer.echo(_text(report), nl=False, err=True)

    if report.errors:
        raise typer.Exit(code=EXIT_PACK_ERROR)
    if report.vulnerabilities:
        raise typer.Exit(code=EXIT_VULNERABLE)
    if fail_under is not None and any(r.below(fail_under) for r in report.runs):
        raise typer.Exit(code=EXIT_BELOW_THRESHOLD)
