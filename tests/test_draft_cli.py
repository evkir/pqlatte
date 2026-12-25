from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte import cli
from pqlatte.claims import ClaimsError, load_claims
from pqlatte.cli import EXIT_UNASSESSED, app
from pqlatte.documents import Document, Statement

runner = CliRunner()
TEXT = "Hybrid key exchange is on by default. TLS 1.0 and 1.1 are disabled. Our PQC team is large."


@pytest.fixture
def source(tmp_path: Path) -> Path:
    path = tmp_path / "answers.txt"
    path.write_text(TEXT)
    return path


def test_a_draft_has_to_be_reviewed(source: Path, tmp_path: Path) -> None:
    out = tmp_path / "claims.toml"
    command = ["claims", "draft", str(source), "--target", "smtp://a.test", "-o", str(out)]
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert "3 sentences read: 2 claims, 2 of them with a suggested check, and 1" in result.stderr
    assert out.stat().st_mode & 0o777 == 0o600

    with pytest.raises(ClaimsError, match="is a draft"):
        load_claims(out)
    checked = runner.invoke(app, ["claims", "check", str(out)], env={"COLUMNS": "300"})
    assert checked.exit_code == 2
    assert "draft = true" in checked.stderr

    # A review is not thrown away by a second draft.
    assert runner.invoke(app, command).exit_code == 2

    out.write_text(out.read_text().replace("draft = true\n", ""))
    file = load_claims(out).file
    assert [c.target for c in file.claim] == ["smtp://a.test"] * 2
    assert file.name == "Drafted from answers.txt"


def test_to_standard_output_without_a_target(source: Path) -> None:
    result = runner.invoke(app, ["claims", "draft", str(source), "--name", "ACME"])
    assert result.exit_code == 0
    assert 'name = "ACME"' in result.stdout
    assert "\ncheck = " not in result.stdout


def test_what_could_not_be_read_is_said(source: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pages = tuple(f"page {i}" for i in range(1, 13))
    document = Document("a.pdf", (Statement("TLS 1.0 is disabled.", "page 13"),), pages)
    monkeypatch.setattr(cli, "read_document", lambda *_: document)
    result = runner.invoke(app, ["claims", "draft", str(source)])
    assert result.exit_code == EXIT_UNASSESSED
    assert "no text, not read: a.pdf, page 1, a.pdf, page 2" in result.stderr
    assert "page 10 and 2 more" in result.stderr


def test_a_document_without_claims(source: Path) -> None:
    source.write_text("Our staff is trained every year.")
    assert runner.invoke(app, ["claims", "draft", str(source)]).exit_code == EXIT_UNASSESSED


@pytest.mark.parametrize("target", ["harness:./x", "a.test:0"])
def test_bad_targets(source: Path, target: str) -> None:
    result = runner.invoke(app, ["claims", "draft", str(source), "--target", target])
    assert result.exit_code == 2


def test_bad_documents(tmp_path: Path) -> None:
    assert runner.invoke(app, ["claims", "draft", str(tmp_path / "missing.txt")]).exit_code == 2
    (tmp_path / "a.docx").write_text("no")
    result = runner.invoke(
        app, ["claims", "draft", str(tmp_path / "a.docx")], env={"COLUMNS": "300"}
    )
    assert result.exit_code == 2
    assert "damaged" in result.stderr
