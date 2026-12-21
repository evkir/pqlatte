import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte import __version__, packs
from pqlatte.cli import EXIT_BELOW_THRESHOLD, EXIT_PACK_ERROR, app
from pqlatte.report import Report
from tests.fixtures.fake_packs import AbsentPack, CrashPack, GoodPack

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


def test_packs_list_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(packs, "load_packs", packs.Registry)
    result = runner.invoke(app, ["packs", "list"])
    assert result.exit_code == 0
    assert "no attack packs installed" in result.output


def test_packs_list_shows_packs_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = packs.Registry(packs={"good": GoodPack}, errors={"bad": "import failed: boom"})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "list"])
    assert result.exit_code == 1
    assert "good\t0.1.0\ttls\tok" in result.output
    assert "bad\tERROR\timport failed: boom" in result.output


def use_packs(monkeypatch: pytest.MonkeyPatch, **found: type[packs.AttackPack]) -> None:
    reg = packs.Registry(packs=dict(found), errors={"broken": "import failed: boom"})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)


def test_scan_text(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, good=GoodPack, absent=AbsentPack)
    result = runner.invoke(app, ["scan", "h:1"])
    assert result.exit_code == 0
    assert result.output.splitlines() == [
        "h:1\tabsent\tabsent..absent\ta=absent,b=absent",
        "h:1\tgood\tsupported..supported\tdefault=supported",
    ]


def test_scan_json_to_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    use_packs(monkeypatch, good=GoodPack)
    out = tmp_path / "r.json"
    result = runner.invoke(app, ["scan", "h:1", "-f", "json", "-o", str(out), "--peer", "x"])
    assert result.exit_code == 0
    rep = Report.model_validate_json(out.read_text())
    assert rep.runs[0].verdict is not None
    assert set(rep.runs[0].verdict.per_peer) == {"x"}
    assert "h:1\tgood" in result.output  # summary still shown


def test_scan_sarif_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, absent=AbsentPack)
    result = runner.invoke(app, ["scan", "h:1", "--format", "sarif"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] == "no"
    assert doc["runs"][0]["results"][0]["level"] == "error"


@pytest.mark.parametrize(
    ("threshold", "code"), [("absent", 0), ("supported", EXIT_BELOW_THRESHOLD)]
)
def test_scan_fail_under(monkeypatch: pytest.MonkeyPatch, threshold: str, code: int) -> None:
    use_packs(monkeypatch, absent=AbsentPack)
    result = runner.invoke(app, ["scan", "h", "--fail-under", threshold])
    assert result.exit_code == code


def test_scan_pack_error_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, crash=CrashPack)
    result = runner.invoke(app, ["scan", "h", "--fail-under", "absent"])
    assert result.exit_code == EXIT_PACK_ERROR
    assert "h\tcrash\tERROR\tRuntimeError: engine exploded" in result.output


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["-p", "nope"], "nope: not installed"),
        (["-p", "broken"], "broken: import failed: boom"),
        (["--fail-under", "inconclusive"], "inconclusive is not a threshold"),
    ],
)
def test_scan_bad_parameters(
    monkeypatch: pytest.MonkeyPatch, args: list[str], message: str
) -> None:
    use_packs(monkeypatch, good=GoodPack)
    result = runner.invoke(app, ["scan", "h", *args])
    assert result.exit_code == 2
    assert message in result.output


def test_scan_without_packs(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch)
    result = runner.invoke(app, ["scan", "h"])
    assert result.exit_code == 2
    assert "no attack packs installed" in result.output
