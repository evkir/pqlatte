import json
import re
import subprocess
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import __version__, packs
from pqlatte.classical import ClassicalUse, Family, Role
from pqlatte.cli import (
    EXIT_BELOW_THRESHOLD,
    EXIT_PACK_ERROR,
    EXIT_UNASSESSED,
    EXIT_VULNERABLE,
    _text,
    app,
)
from pqlatte.evidence import Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.report import PackRun, Report
from tests.fixtures.fake_packs import AbsentPack, CrashPack, GoodPack, KemPack, LoudPack, MutePack

runner = CliRunner()

SCOPE = """
version = 1
name = "test"
connections_per_minute = 60000
[[target]]
host = "h"
ports = [1, 443]
"""


@pytest.fixture(autouse=True)
def scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "scope.toml"
    path.write_text(SCOPE)
    monkeypatch.setenv("PQLATTE_SCOPE", str(path))
    return path


def audit(scope: Path) -> list[dict[str, Any]]:
    lines = (scope.parent / "pqlatte-audit.jsonl").read_text().splitlines()
    return [json.loads(x) for x in lines]


def test_version_long_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"pqlatte {__version__}"


def test_text_shows_control_characters_instead_of_sending_them(tmp_path: Path) -> None:
    """A saved report can come from anyone, and the terminal would obey it."""
    run = PackRun.failed("p", "1", "t", "\x1b[2Jclean\r\nh\tgood\tnegotiated\u202e")
    saved = tmp_path / "r.json"
    saved.write_text(Report(started_at=datetime.now(UTC), runs=(run,)).to_json())
    result = runner.invoke(app, ["report", str(saved), "-f", "text"], color=True)
    assert result.stdout == (
        "t\tp\tERROR\t\\u{001b}[2Jclean\\u{000d}\\u{000a}h\\u{0009}good\\u{0009}negotiated"
        "\\u{202e}\n"
    )


def test_a_new_report_is_readable_by_its_owner_only(tmp_path: Path) -> None:
    source, new, old = (tmp_path / name for name in ("source.json", "new.txt", "old.txt"))
    run = PackRun.failed("p", "1", "t", "e")
    source.write_text(Report(started_at=datetime.now(UTC), runs=(run,)).to_json())
    old.write_text("longer than the report " * 1000)
    old.chmod(0o640)
    for path in (new, old):
        result = runner.invoke(app, ["report", str(source), "-f", "text", "-o", str(path)])
        assert result.exit_code == 0
        assert path.read_text() == "t\tp\tERROR\te\n"
    assert [p.stat().st_mode & 0o777 for p in (new, old)] == [0o600, 0o640]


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
    assert "needs scope permission: discovery, default port 443" in result.output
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


def test_text_lists_classical_use_by_family() -> None:
    use = [
        ClassicalUse(target="h:1", family=f, role=r, algorithm=a)
        for f, r, a in (
            (Family.ECC, Role.KEY_EXCHANGE, "X25519"),
            (Family.ECC, Role.KEY_EXCHANGE, "secp256r1"),
            (Family.RSA, Role.CERTIFICATE_KEY, "RSA-2048"),
            (Family.RSA, Role.KEY_EXCHANGE, "RSA key transport in TLS 1.2"),
        )
    ]
    report = Report(started_at=datetime.now(UTC), classical=tuple(use))
    assert _text(report).splitlines() == [
        "h:1\tclassical\tECC\tkey exchange: X25519, secp256r1",
        "h:1\tclassical\tRSA\t"
        "certificate key: RSA-2048; key exchange: RSA key transport in TLS 1.2",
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


def flat(text: str) -> str:
    """Typer wraps errors in a box and colors them on GitHub Actions; undo both."""
    return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", text).replace("│", " ").split())


def test_network_targets_need_a_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, good=GoodPack, kem=KemPack)
    monkeypatch.delenv("PQLATTE_SCOPE")
    result = runner.invoke(app, ["scan", "h"])
    assert result.exit_code == 2
    assert "network targets need --scope FILE" in flat(result.output)
    # A local library is not a network target.
    assert runner.invoke(app, ["scan", "harness:x", "--peer", "ok"]).exit_code == 0


def test_one_unauthorized_target_stops_the_whole_scan(
    monkeypatch: pytest.MonkeyPatch, scope: Path
) -> None:
    use_packs(monkeypatch, good=GoodPack)
    result = runner.invoke(app, ["scan", "h", "evil.test"])
    assert result.exit_code == 2
    assert "not authorized: evil.test: evil.test is not listed" in flat(result.output)
    assert [(e["event"], e.get("target")) for e in audit(scope)] == [
        ("scan_requested", None),
        ("refused", "evil.test"),
    ]


def test_scan_is_audited(monkeypatch: pytest.MonkeyPatch, scope: Path) -> None:
    use_packs(monkeypatch, good=GoodPack, crash=CrashPack)
    runner.invoke(app, ["scan", "h:1"])
    events = audit(scope)
    assert [e["event"] for e in events] == [
        "scan_requested",
        *["run_started", "run_finished"] * 2,
        "scan_finished",
    ]
    assert events[0]["targets"] == ["h:1"]
    assert events[2]["error"] == "RuntimeError: engine exploded"
    assert (events[4]["connections"], events[5]["connections"]) == (1, 1)
    assert len({e["scan"] for e in events}) == 1


def test_unusable_scope_or_log(monkeypatch: pytest.MonkeyPatch, scope: Path) -> None:
    use_packs(monkeypatch, good=GoodPack)
    scope.write_text("audit_log = '.'" + SCOPE)
    result = runner.invoke(app, ["scan", "h"])
    assert result.exit_code == 2
    assert "cannot write the audit log" in flat(result.output)
    scope.write_text("nonsense")
    result = runner.invoke(app, ["scan", "h"])
    assert result.exit_code == 2
    assert "bad scope file" in flat(result.output)


def test_a_default_pack_out_of_scope_is_shown_as_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, good=GoodPack, loud=LoudPack)
    result = runner.invoke(app, ["scan", "h:1"])
    assert result.exit_code == 0
    skipped = "h:1\tloud\tSKIPPED\tactive testing is not allowed for h:1"
    assert result.output.splitlines()[1] == skipped
    doc = json.loads(runner.invoke(app, ["scan", "h:1", "-f", "sarif"]).output)
    notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert notes[0]["message"]["text"].startswith("h:1: loud skipped: active testing")
    # Named, it is a refusal: the caller asked for something not authorized.
    result = runner.invoke(app, ["scan", "h:1", "-p", "good", "-p", "loud"])
    assert result.exit_code == 2


def test_a_target_nobody_could_assess_is_not_a_success(monkeypatch: pytest.MonkeyPatch) -> None:
    use_packs(monkeypatch, mute=MutePack)
    assert runner.invoke(app, ["scan", "h"]).exit_code == EXIT_UNASSESSED
    partly = ["scan", "h", "--peer", "unclear", "--peer", "x"]
    assert runner.invoke(app, partly).exit_code == 0
    # Another pack assessed the target, and nobody asked for this one by name.
    use_packs(monkeypatch, mute=MutePack, good=GoodPack)
    assert runner.invoke(app, ["scan", "h"]).exit_code == 0
    named = runner.invoke(app, ["scan", "h", "-p", "mute", "-p", "good"])
    assert named.exit_code == EXIT_UNASSESSED
    below = runner.invoke(app, ["scan", "h", "--fail-under", "absent"])
    assert below.exit_code == EXIT_BELOW_THRESHOLD


def test_scope_check(monkeypatch: pytest.MonkeyPatch, scope: Path) -> None:
    use_packs(monkeypatch, good=GoodPack, loud=LoudPack)
    result = runner.invoke(app, ["scope", "check", "h:1", "h"])
    assert result.exit_code == 0
    assert result.output.splitlines() == [
        "h:1\tgood\tallowed",
        "h\tgood\tallowed",
        "h:1\tloud\tskipped\tactive testing is not allowed for h:1",
        "h\tloud\tskipped\tpack loud has no default port, name one",
    ]
    result = runner.invoke(app, ["scope", "check", "h:2"])
    assert result.exit_code == 2
    assert "h:2\tgood\trefused\tport 2 is not listed for h" in result.output
    assert not (scope.parent / "pqlatte-audit.jsonl").exists()


def test_scan_html(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    use_packs(monkeypatch, good=GoodPack)
    out = tmp_path / "r.html"
    result = runner.invoke(app, ["scan", "h", "-f", "html", "-o", str(out)])
    assert result.exit_code == 0
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert "supported" in result.stderr


@pytest.mark.parametrize(
    ("args", "start"),
    [([], "<!DOCTYPE html>"), (["-f", "sarif"], '{\n  "$schema"'), (["-f", "text"], "harness:x\t")],
)
def test_saved_report_in_another_format(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, args: list[str], start: str
) -> None:
    use_packs(monkeypatch, kem=KemPack)
    saved = tmp_path / "r.json"
    assert runner.invoke(app, ["scan", "harness:x", "-f", "json", "-o", str(saved)]).exit_code == (
        EXIT_VULNERABLE
    )
    result = runner.invoke(app, ["report", str(saved), *args])
    assert result.exit_code == 0
    assert result.stdout.startswith(start)
    back = runner.invoke(app, ["report", str(saved), "-f", "json"])
    assert back.stdout == saved.read_text(encoding="utf-8")


@pytest.mark.parametrize("content", [None, "{}", "not json"])
def test_not_a_saved_report(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "r.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    result = runner.invoke(app, ["report", str(path)])
    assert result.exit_code == 2
    assert "not a PQLatte JSON" in result.output
