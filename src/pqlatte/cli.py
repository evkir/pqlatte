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
