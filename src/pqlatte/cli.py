"""Command-line entry point."""

from typing import Annotated

import typer

from pqlatte import __version__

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
    from pqlatte.packs import load_packs

    reg = load_packs()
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
