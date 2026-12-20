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
