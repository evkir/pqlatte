import json
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte import __version__, packs
from pqlatte.cli import EXIT_BELOW_THRESHOLD, EXIT_PACK_ERROR, EXIT_VULNERABLE, app
from pqlatte.evidence import Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.report import Report
from tests.fixtures.fake_packs import AbsentPack, CrashPack, GoodPack, KemPack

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


def test_packs_show(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = packs.Registry(packs={"good": GoodPack})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "show", "good"])
    assert result.exit_code == 0
    assert "name: good" in result.output
    assert "version: 0.1.0" in result.output
    assert "surfaces: tls" in result.output
    assert "summary: ok" in result.output
    assert "default peer profiles: default" in result.output
    assert "references:" not in result.output


def test_packs_show_with_references(monkeypatch: pytest.MonkeyPatch) -> None:
    class PackWithRefs(AttackPack):
        info = PackInfo(
            name="refs",
            version="1.0.0",
            summary="has refs",
            surfaces=frozenset({Surface.TLS}),
            references=("https://example.com/ref1", "https://example.com/ref2"),
        )
        default_profiles = ("profile1", "profile2")

        def run(self, ctx: RunContext) -> Iterable[Finding]:
            return []

    reg = packs.Registry(packs={"refs": PackWithRefs})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "show", "refs"])
    assert result.exit_code == 0
    assert "name: refs" in result.output
    assert "version: 1.0.0" in result.output
    assert "surfaces: tls" in result.output
    assert "summary: has refs" in result.output
    assert "default peer profiles: profile1,profile2" in result.output
    assert "references:" in result.output
    assert "  https://example.com/ref1" in result.output
    assert "  https://example.com/ref2" in result.output


def test_packs_show_unknown_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = packs.Registry(packs={"good": GoodPack}, errors={"bad": "import failed: boom"})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "show", "bad"])
    assert result.exit_code == 2
    assert "bad: import failed: boom" in result.output


def test_packs_show_not_installed_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = packs.Registry(packs={"good": GoodPack})
    monkeypatch.setattr(packs, "load_packs", lambda: reg)
    result = runner.invoke(app, ["packs", "show", "missing"])
    assert result.exit_code == 2
    assert "missing: not installed" in result.output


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


def test_opt_in_pack_runs_only_when_named(monkeypatch: pytest.MonkeyPatch) -> None:
    class Loud(GoodPack):
        opt_in = True

    use_packs(monkeypatch, good=GoodPack, loud=Loud)
    assert "loud" not in runner.invoke(app, ["scan", "h:1"]).output
    assert runner.invoke(app, ["scan", "h:1", "-p", "loud"]).output.startswith("h:1\tgood")
    assert "opt-in: runs only with --pack" in runner.invoke(app, ["packs", "show", "loud"]).output


def test_scan_text_implementation_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, kem=KemPack)
    result = runner.invoke(app, ["scan", "harness:x", "--peer", "ok"])
    assert result.exit_code == 0
    assert result.output.splitlines() == ["harness:x\tkem\tpassed\tok"]
    result = runner.invoke(app, ["scan", "harness:x"])
    assert result.exit_code == EXIT_VULNERABLE
    assert result.output.splitlines() == [
        "harness:x\tkem\tfailed\tok | broken",
        "harness:x\tkem\tVULNERABLE\thigh: bypass",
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


def test_scan_cbom_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, kem=KemPack)
    result = runner.invoke(app, ["scan", "harness:x", "--format", "cbom"])
    assert result.exit_code == EXIT_VULNERABLE
    doc = json.loads(result.output)
    assert (doc["bomFormat"], doc["specVersion"]) == ("CycloneDX", "1.7")
    assert [v["id"] for v in doc["vulnerabilities"]] == ["mlkem-implicit-rejection"]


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


def test_vulnerability_beats_threshold_but_not_pack_error(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, absent=AbsentPack, kem=KemPack)
    result = runner.invoke(app, ["scan", "h", "harness:x", "--fail-under", "negotiated"])
    assert result.exit_code == EXIT_VULNERABLE
    assert [line.split("\t")[1] for line in result.output.splitlines()] == ["absent", "kem", "kem"]
    use_packs(monkeypatch, crash=CrashPack, kem=KemPack)
    assert runner.invoke(app, ["scan", "h", "harness:x"]).exit_code == EXIT_PACK_ERROR


def test_target_no_selected_pack_accepts(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, good=GoodPack)
    result = runner.invoke(app, ["scan", "h", "harness:x"])
    assert result.exit_code == 2
    assert "no selected pack accepts 'harness:x'" in result.output
