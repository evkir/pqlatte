import subprocess
import sys

from typer.testing import CliRunner

from pqlatte import __version__
from pqlatte.cli import app

runner = CliRunner()


def test_version_long_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"pqlatte {__version__}"


def test_version_short_flag() -> None:
    result = runner.invoke(app, ["-V"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_module_entrypoint() -> None:
    out = subprocess.run(
        [sys.executable, "-m", "pqlatte", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == f"pqlatte {__version__}"


def test_packs_list_empty(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from pqlatte import packs

    monkeypatch.setattr(packs, "load_packs", lambda: packs.Registry())
    result = runner.invoke(app, ["packs", "list"])
    assert result.exit_code == 0
    assert "no attack packs installed" in result.output


def test_packs_list_shows_packs_and_errors(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from pqlatte import packs
    from tests.fixtures.fake_packs import GoodPack

    reg = packs.Registry(packs={"good": GoodPack}, errors={"bad": "import failed: boom"})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "list"])
    assert result.exit_code == 1
    assert "good\t0.1.0\ttls\tok" in result.output
    assert "bad\tERROR\timport failed: boom" in result.output
