"""The KEM pack against the lab's harness images, checked against lab/ground_truth.json.

Runs only with the lab images built and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path

import pytest

from pqlatte.builtin_packs._harness import level_digests
from pqlatte.builtin_packs.kem_rejection import KemImplicitRejectionPack
from pqlatte.scan import run_pack

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

SUITE = json.loads((Path(__file__).parents[1] / "lab" / "ground_truth.json").read_text())["suites"][
    "kem-harness"
]


def test_suite_runs_this_pack() -> None:
    assert SUITE["pack"] == KemImplicitRejectionPack.info.name


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize("name", sorted(SUITE["targets"]))
def test_pack_matches_ground_truth(name: str) -> None:
    spec = SUITE["targets"][name]
    run = run_pack(KemImplicitRejectionPack, f"harness:{spec['harness']}", None, 60)
    assert run.error is None
    assert level_digests(run.checks) == spec["expect"]
    assert bool(run.vulnerabilities) is spec["vulnerable"]
