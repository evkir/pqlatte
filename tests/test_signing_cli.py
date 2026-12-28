"""keygen, sign and verify."""

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import __version__
from pqlatte.cli import EXIT_BAD_SIGNATURE, EXIT_PACK_ERROR, EXIT_UNASSESSED, app
from pqlatte.html_report import to_html
from pqlatte.report import Report
from tests.test_recheck import checked, claim_more_than_shown, flip_claim, scope

__all__ = ["checked", "scope"]
runner = CliRunner()


@pytest.fixture
def key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("PQLATTE_KEY_PASSPHRASE", "secret")
    path = tmp_path / "my.key"
    made = runner.invoke(app, ["keygen", str(path)])
    assert made.exit_code == 0, made.output
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_text().count("BEGIN ENCRYPTED PRIVATE KEY") == 2
    return path


def saved(tmp_path: Path, raw: dict[str, Any]) -> str:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(raw))
    return str(path)


def test_sign_and_verify(tmp_path: Path, key: Path, checked: dict[str, Any]) -> None:
    report = saved(tmp_path, checked)
    signed = runner.invoke(app, ["sign", report, "-k", str(key), "--signer", "MASec Lab"])
    assert signed.exit_code == 0, signed.output
    result = runner.invoke(app, ["verify", report, "-k", f"{key}.pub"])
    assert result.exit_code == 0, result.output
    assert "\tsigned\tby MASec Lab, " in result.output
    assert "\tconsistent\t" in result.output
    fingerprint = signed.output.split("\t")[1].strip()
    assert fingerprint in result.output

    Path(report).write_text(Path(report).read_text() + " ")
    result = runner.invoke(app, ["verify", report, "-k", f"{key}.pub"])
    assert result.exit_code == EXIT_BAD_SIGNATURE
    assert "BAD SIGNATURE" in result.output
    assert "consistent" not in result.output


@pytest.mark.parametrize(
    ("version", "code"), [(__version__, EXIT_BAD_SIGNATURE), ("0.4.0a1", EXIT_UNASSESSED)]
)
def test_a_signer_who_changed_a_verdict(
    tmp_path: Path, key: Path, checked: dict[str, Any], version: str, code: int
) -> None:
    flip_claim(checked)
    checked["tool_version"] = version
    report = saved(tmp_path, checked)
    runner.invoke(app, ["sign", report, "-k", str(key)])
    result = runner.invoke(app, ["verify", report, "-k", f"{key}.pub"])
    assert result.exit_code == code
    assert "\tsigned\t" in result.output
    assert "INCONSISTENT\tclaim good" in result.output


@pytest.mark.parametrize(
    ("version", "code"), [(__version__, EXIT_BAD_SIGNATURE), ("0.4.0a1", EXIT_UNASSESSED)]
)
def test_a_signer_whose_verdict_has_no_evidence(
    tmp_path: Path, key: Path, checked: dict[str, Any], version: str, code: int
) -> None:
    claim_more_than_shown(checked["scan"])
    checked["scan"]["tool_version"] = version
    report = saved(tmp_path, checked["scan"])
    runner.invoke(app, ["sign", report, "-k", str(key)])
    result = runner.invoke(app, ["verify", report, "-k", f"{key}.pub"])
    assert result.exit_code == code
    assert "INCONSISTENT\tnot a valid report: " in result.output


def test_other_formats_and_a_second_signer(
    tmp_path: Path, key: Path, checked: dict[str, Any]
) -> None:
    page = tmp_path / "report.html"
    page.write_text(to_html(Report.model_validate(checked["scan"])))
    second = tmp_path / "second.key"
    runner.invoke(app, ["keygen", str(second)])
    mine = str(tmp_path / "second.sig")
    assert runner.invoke(app, ["sign", str(page), "-k", str(key)]).exit_code == 0
    assert runner.invoke(app, ["sign", str(page), "-k", str(second), "-o", mine]).exit_code == 0
    result = runner.invoke(app, ["verify", str(page), "-k", f"{key}.pub"])
    assert (result.exit_code, "not judged again" in result.output) == (0, True)
    args = ["verify", str(page), "-k", f"{second}.pub", "-s", mine]
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, args[:-2]).exit_code == EXIT_BAD_SIGNATURE


def test_nothing_is_replaced(tmp_path: Path, key: Path) -> None:
    before = key.read_bytes()
    assert runner.invoke(app, ["keygen", str(key)]).exit_code == EXIT_PACK_ERROR
    assert key.read_bytes() == before
    report = tmp_path / "r.txt"
    report.write_text("x")
    assert runner.invoke(app, ["sign", str(report), "-k", str(key)]).exit_code == 0
    first = (tmp_path / "r.txt.sig").read_bytes()
    assert runner.invoke(app, ["sign", str(report), "-k", str(key)]).exit_code == EXIT_PACK_ERROR
    assert (tmp_path / "r.txt.sig").read_bytes() == first


def test_bad_arguments(tmp_path: Path, key: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = tmp_path / "r.txt"
    report.write_text("x")
    # No signature, no such key, the private key in place of the public one.
    assert runner.invoke(app, ["verify", str(report), "-k", f"{key}.pub"]).exit_code == 2
    runner.invoke(app, ["sign", str(report), "-k", str(key)])
    assert runner.invoke(app, ["verify", str(report), "-k", "none"]).exit_code == 2
    assert runner.invoke(app, ["verify", str(report), "-k", str(key)]).exit_code == 2
    monkeypatch.setenv("PQLATTE_KEY_PASSPHRASE", "wrong")
    args = ["sign", str(report), "-k", str(key), "-o", str(tmp_path / "again.sig")]
    assert runner.invoke(app, args).exit_code == 2


def test_the_passphrase_is_asked_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PQLATTE_KEY_PASSPHRASE", raising=False)
    key, plain = tmp_path / "a.key", tmp_path / "b.key"
    assert runner.invoke(app, ["keygen", str(key)], input="pw\npw\n").exit_code == 0
    assert runner.invoke(app, ["keygen", str(plain)], input="\n\n").exit_code == 0
    assert "BEGIN PRIVATE KEY" in plain.read_text()
    report = tmp_path / "r.txt"
    report.write_text("x")
    asked = runner.invoke(app, ["sign", str(report), "-k", str(key)], input="pw\n")
    assert asked.exit_code == 0, asked.output
    args = ["sign", str(report), "-k", str(plain), "-o", str(tmp_path / "b.sig")]
    assert runner.invoke(app, args).exit_code == 0
