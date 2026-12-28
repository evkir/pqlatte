"""The JSON files for other programs, and their format version."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from pqlatte.bench import Benchmark
from pqlatte.claim_checks import ClaimResult, ClaimsReport, ClaimVerdict
from pqlatte.claims import Claim
from pqlatte.cli import app
from pqlatte.discovery import Discovery
from pqlatte.formats import Document, explain
from pqlatte.report import PackRun, Report, ScopeRef

NOW = datetime(2026, 12, 28, tzinfo=UTC)
UNTESTED = ClaimResult(
    claim=Claim(id="staff", says="Our staff is trained."),
    verdict=ClaimVerdict.NOT_TESTABLE,
    reason="no check named: ask for documents",
)
DOCUMENTS: list[Document] = [
    Report(started_at=NOW, runs=(PackRun.failed("p", "1", "t", "e"),)),
    ClaimsReport(name="n", claims_sha256="0" * 64, started_at=NOW, results=(UNTESTED,)),
    Discovery(started_at=NOW, scope=ScopeRef(name="s", sha256="0" * 64), hosts=("192.0.2.1",)),
    Benchmark(started_at=NOW, seconds=1.0, cpu="c", system="s", results=()),
]


def kind(document: Document) -> str:
    return type(document).__name__


@pytest.mark.parametrize("document", DOCUMENTS, ids=kind)
def test_a_document_reads_what_it_writes(document: Document) -> None:
    text = document.to_json()
    assert json.loads(text)["schema_version"] == "1"
    assert type(document).model_validate_json(text) == document


@pytest.mark.parametrize("version", ["2", 1, None])
@pytest.mark.parametrize("document", DOCUMENTS, ids=kind)
def test_another_format_version_is_refused(document: Document, version: Any) -> None:
    raw = json.loads(document.to_json()) | {"schema_version": version, "tool_version": "9.0.0"}
    # The version is the reason given, not the fields that come with it.
    raw["new_field"] = "unheard of"
    with pytest.raises(ValidationError) as caught:
        type(document).model_validate_json(json.dumps(raw))
    assert explain(caught.value) == (
        f"format version {version!r}, written by PQLatte 9.0.0; this version reads '1'"
    )


def test_explain_names_the_first_problem_and_counts_the_rest() -> None:
    with pytest.raises(ValidationError) as caught:
        Report.model_validate({"runs": 1, "extra": 2})
    text = explain(caught.value)
    assert text.startswith("started_at: Field required")
    assert text.endswith("(and 2 more)")
    assert explain(OSError("gone")) == "gone"


@pytest.mark.parametrize(
    ("args", "document"),
    [
        (["report"], DOCUMENTS[0]),
        (["claims", "report"], DOCUMENTS[1]),
        (["scan", "-p", "tls-x509", "--found"], DOCUMENTS[2]),
    ],
)
def test_commands_say_which_version_they_cannot_read(
    tmp_path: Path, args: list[str], document: Document
) -> None:
    raw = json.loads(document.to_json()) | {"schema_version": "2"}
    path = tmp_path / "new.json"
    path.write_text(json.dumps(raw))
    result = CliRunner().invoke(app, [*args, str(path)], env={"COLUMNS": "300"})
    assert result.exit_code == 2
    assert "format version '2'" in result.output
