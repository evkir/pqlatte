"""Discovery in the docker lab: it finds what lab/compose.yaml starts, and nothing else."""

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte.cli import app

LAB = Path(__file__).parents[1] / "lab"
EXPECTED = {
    "127.0.0.1:12221": "ssh",
    "127.0.0.1:12223": "ssh",
    "127.0.0.1:14433": "tls",
    "127.0.0.1:14439": "tls",  # only ML-KEM-1024 groups
    "127.0.0.1:14454": "tls",  # nothing newer than TLS 1.2
    "127.0.0.1:14473": "unknown",  # PostgreSQL without TLS, on a port that says nothing
    "imap://127.0.0.1:14474": "tls",
    "pop3://127.0.0.1:14475": "tls",
}


@pytest.mark.lab
@pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")
def test_the_lab_is_found_and_scanned(tmp_path: Path) -> None:
    scope, out = tmp_path / "scope.toml", tmp_path / "found.json"
    ports = [int(t.rpartition(":")[2]) for t in EXPECTED]
    scope.write_text(
        'version = 1\nname = "lab"\nconnections_per_minute = 6000\n'
        f'[[target]]\nhost = "127.0.0.1"\nports = {[*ports, 14499]}\n'  # nobody is at 14499
    )
    args = ["discover", "-s", str(scope), "-f", "json", "-o", str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    services = json.loads(out.read_text())["services"]
    assert {s["target"]: s["kind"] for s in services} == EXPECTED

    args = ["scan", "--found", str(out), "-s", str(scope), "--peer", "chrome-158"]
    result = CliRunner().invoke(app, [*args, "-p", "tls-pq-negotiation"])
    assert result.exit_code == 0, result.output
    tested = {line.split("\t")[0] for line in result.stdout.splitlines()}
    assert tested == {t for t, kind in EXPECTED.items() if kind == "tls"}
