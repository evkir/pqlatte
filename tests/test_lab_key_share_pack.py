"""The key-share pack against the docker lab, checked against lab/ground_truth.json.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest

from pqlatte.builtin_packs.tls_key_share import digests
from pqlatte.packs import load_packs
from pqlatte.scan import run_pack

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

LAB = Path(__file__).parents[1] / "lab"
SUITE: dict[str, Any] = json.loads((LAB / "ground_truth.json").read_text())["suites"][
    "tls-key-share"
]


def test_ports_match_the_compose_file() -> None:
    compose = (LAB / "compose.yaml").read_text()
    for name, spec in SUITE["targets"].items():
        service = compose.split(f"\n  {name}:\n", 1)[1].split("\n\n", 1)[0]
        assert f'"127.0.0.1:{spec["port"]}:4433"' in service


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize("name", sorted(SUITE["targets"]))
def test_pack_matches_ground_truth(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in SUITE["env"].items():
        monkeypatch.setenv(key, os.environ.get(key, value))
    spec = SUITE["targets"][name]
    run = run_pack(load_packs().packs[SUITE["pack"]], f"127.0.0.1:{spec['port']}", None, 10)
    assert run.error is None
    assert digests(run.checks) == spec["expect"]
    assert [v.id for v in run.vulnerabilities] == spec["vulnerabilities"]
