import json
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte.claim_checks import RULES, check_claims
from pqlatte.claims import Check, load_claims
from pqlatte.cli import EXIT_BELOW_THRESHOLD, EXIT_PACK_ERROR, EXIT_UNASSESSED, app
from pqlatte.html_report import claims_to_html
from pqlatte.packs import AttackPack
from tests.fixtures.fake_packs import CrashPack
from tests.test_claim_checks import FakeInventory, FakeNegotiation
from tests.test_html_report import Page

runner = CliRunner()
SCOPE = """
version = 1
name = "test"
connections_per_minute = 60000
[[target]]
host = "h"
ports = [443]
"""
HEAD = 'version = 1\nname = "ACME"\n'
GOOD = '[[claim]]\nid = "good"\nsays = "Default."\ntarget = "h"\ncheck = "pq-by-default"\n'
BAD = '[[claim]]\nid = "bad"\nsays = "<b>Only</b>"\ntarget = "h"\ncheck = "pq-only"\n'
OPEN = '[[claim]]\nid = "open"\nsays = "Trained."\nsource = "question 29"\n'
CRASH = '[[claim]]\nid = "crash"\nsays = "x"\ntarget = "h"\ncheck = "pq-certificate"\n'


@pytest.fixture(autouse=True)
def scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    fakes: dict[Check, type[AttackPack]] = {
        Check.PQ_BY_DEFAULT: FakeNegotiation,
        Check.PQ_ONLY: FakeInventory,
        Check.PQ_CERTIFICATE: CrashPack,
    }
    for check, fake in fakes.items():
        monkeypatch.setitem(RULES, check, replace(RULES[check], packs={"tls": fake}))
    path = tmp_path / "scope.toml"
    path.write_text(SCOPE)
    monkeypatch.setenv("PQLATTE_SCOPE", str(path))
    return path


def claims(tmp_path: Path, *parts: str) -> str:
    path = tmp_path / "claims.toml"
    path.write_text(HEAD + "".join(parts))
    return str(path)


def test_one_line_per_claim(tmp_path: Path) -> None:
    result = runner.invoke(app, ["claims", "check", claims(tmp_path, GOOD, BAD, OPEN)])
    assert result.exit_code == EXIT_BELOW_THRESHOLD
    rows = [line.split("\t") for line in result.stdout.splitlines()]
    assert [r[:3] for r in rows] == [
        ["good", "confirmed", "h"],
        ["bad", "refuted", "h"],
        ["open", "not-testable", "-"],
    ]


@pytest.mark.parametrize(
    ("parts", "code"),
    [
        ((GOOD, OPEN), 0),
        ((OPEN,), 0),
        ((GOOD, BAD), EXIT_BELOW_THRESHOLD),
        ((BAD, CRASH), EXIT_PACK_ERROR),
    ],
)
def test_exit_codes(tmp_path: Path, parts: tuple[str, ...], code: int) -> None:
    assert runner.invoke(app, ["claims", "check", claims(tmp_path, *parts)]).exit_code == code


def test_an_open_question_is_not_a_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rule = RULES[Check.LIBRARY_CORRECT]  # finds no tested library in a plain negotiation
    monkeypatch.setitem(RULES, Check.LIBRARY_CORRECT, replace(rule, packs={"tls": FakeNegotiation}))
    path = claims(tmp_path, GOOD.replace("pq-by-default", "library-correct"))
    assert runner.invoke(app, ["claims", "check", path]).exit_code == EXIT_UNASSESSED


def test_a_target_outside_the_scope_is_refused(tmp_path: Path, scope: Path) -> None:
    path = claims(tmp_path, GOOD, BAD.replace('"h"', '"elsewhere"'))
    assert runner.invoke(app, ["claims", "check", path]).exit_code == 2
    lines = (scope.parent / "pqlatte-audit.jsonl").read_text().splitlines()
    events = [json.loads(x) for x in lines]
    assert [e["event"] for e in events] == ["scan_requested", "refused"]
    assert events[1]["reason"] == "elsewhere is not listed"


def test_network_claims_need_a_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PQLATTE_SCOPE")
    assert runner.invoke(app, ["claims", "check", claims(tmp_path, GOOD)]).exit_code == 2
    assert runner.invoke(app, ["claims", "check", claims(tmp_path, OPEN)]).exit_code == 0


def test_a_bad_file_is_an_error(tmp_path: Path) -> None:
    path = claims(tmp_path, GOOD, "x = 1\n")
    assert runner.invoke(app, ["claims", "check", path]).exit_code == 2


def test_json_can_be_shown_as_html_later(tmp_path: Path) -> None:
    saved, page = tmp_path / "c.json", tmp_path / "c.html"
    args = ["claims", "check", claims(tmp_path, GOOD, BAD, OPEN), "-f", "json", "-o", str(saved)]
    result = runner.invoke(app, args)
    assert result.stderr.startswith("good\tconfirmed\t")
    assert saved.stat().st_mode & 0o777 == 0o600
    assert [r["verdict"] for r in json.loads(saved.read_text())["results"]] == [
        "confirmed",
        "refuted",
        "not-testable",
    ]
    assert runner.invoke(app, ["claims", "report", str(saved), "-o", str(page)]).exit_code == 0
    html = page.read_text()
    shown = Page(html)
    text = shown.sections["Claims"]
    assert "<b>" not in html
    assert "<b>Only</b>" in text
    assert "Source: question 29" in text
    assert text.index("bad: refuted") < text.index("good: confirmed") < text.index("open: not")
    assert "Evidence" in shown.sections
    assert runner.invoke(app, ["report", str(saved)]).exit_code == 2  # another kind of report


def test_html_without_a_scan(tmp_path: Path) -> None:
    report = check_claims(load_claims(Path(claims(tmp_path, OPEN))), None)
    assert list(Page(claims_to_html(report)).sections) == ["Claims"]


def test_a_scan_report_is_not_a_claims_report(tmp_path: Path) -> None:
    other = tmp_path / "x.json"
    other.write_text("{}")
    result = runner.invoke(app, ["claims", "report", str(other)])
    assert result.exit_code == 2


def test_every_check_is_listed() -> None:
    lines = runner.invoke(app, ["claims", "list"]).stdout.splitlines()
    assert [x.partition("\t")[0] for x in lines] == [c.value for c in Check]
