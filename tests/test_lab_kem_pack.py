"""The library packs against the lab's harness images, checked against lab/ground_truth.json.

Every suite with mode "harness" names its pack; each target runs that pack
once, or for `lab_test_profiles` only where the full run is slow (`make verify`
always does the full one). Runs only with the lab images built and PQLATTE_LAB=1 (`make lab-test`).
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest

from pqlatte.builtin_packs._harness import level_digests
from pqlatte.packs import load_packs
from pqlatte.scan import run_pack

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

SUITES: dict[str, dict[str, Any]] = {
    name: suite
    for name, suite in json.loads(
        (Path(__file__).parents[1] / "lab" / "ground_truth.json").read_text()
    )["suites"].items()
    if suite.get("mode") == "harness"
}
CASES = sorted((s, t) for s, suite in SUITES.items() for t in suite["targets"])


def test_every_harness_suite_names_an_installed_pack() -> None:
    assert set(SUITES) == {"kem-harness", "kem-wycheproof", "sig-slhdsa", "sig-wycheproof"}
    installed = load_packs().packs
    assert all(suite["pack"] in installed for suite in SUITES.values())


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize(("suite", "name"), CASES)
def test_pack_matches_ground_truth(suite: str, name: str) -> None:
    spec = SUITES[suite]["targets"][name]
    peers = SUITES[suite].get("lab_test_profiles", list(spec["expect"]))
    pack = load_packs().packs[SUITES[suite]["pack"]]
    run = run_pack(pack, f"{SUITES[suite]['prefix']}:{spec['harness']}", peers, 60)
    assert run.error is None
    assert level_digests(run.checks) == {p: spec["expect"][p] for p in peers}
    assert bool(run.vulnerabilities) is spec["vulnerable"]
