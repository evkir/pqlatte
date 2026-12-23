"""lab/scope.toml authorizes the lab and nothing else; with the lab up, a scan obeys it."""

import os
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte.cli import EXIT_UNASSESSED, app
from pqlatte.scope import Activity, load_scope

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

LAB = Path(__file__).parents[1] / "lab"
SCOPE = load_scope(LAB / "scope.toml").scope


def test_lab_scope_lists_exactly_the_published_ports() -> None:
    compose = (LAB / "compose.yaml").read_text()
    published = {int(p) for p in re.findall(r'"127\.0\.0\.1:(\d+)[:"]', compose)}
    listed = {p for t in SCOPE.target if t.ports != "any" for p in t.ports}
    assert listed == published
    assert {t.host for t in SCOPE.target} == {"127.0.0.1/32"}


def test_active_testing_is_limited_to_the_key_share_targets() -> None:
    assert SCOPE.refusal("127.0.0.1", 14441, Activity.ACTIVE) is None
    assert SCOPE.refusal("127.0.0.1", 14431, Activity.ACTIVE) is not None


@pytest.mark.lab
@needs_lab
def test_a_scan_with_a_tight_rate_limit(tmp_path: Path) -> None:
    scope = tmp_path / "scope.toml"
    text = (LAB / "scope.toml").read_text()
    text = text.replace("= 6000", "= 120").replace("../.lab/audit.jsonl", "audit.jsonl")
    scope.write_text(text)
    args = ["scan", "127.0.0.1:14431", "-p", "tls-pq-negotiation", "-s", str(scope)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert '"connections": 11' in (tmp_path / "audit.jsonl").read_text()


@pytest.mark.lab
@needs_lab
def test_the_wrong_protocol_is_unassessed() -> None:
    # A TLS client on an SSH port: reachable, but nothing can be concluded.
    args = ["scan", "127.0.0.1:12221", "-p", "tls-pq-negotiation", "-s", str(LAB / "scope.toml")]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == EXIT_UNASSESSED, result.output
