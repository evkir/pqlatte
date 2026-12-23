"""`pqlatte bench` with the lab's harness images: every operation is measured.

No times are checked, they depend on the machine. Runs only with the lab
images built and PQLATTE_LAB=1 (`make lab-test`).
"""

import json
import os
from pathlib import Path

import pytest

from pqlatte import bench

LAB = Path(__file__).parents[1] / "lab" / "ground_truth.json"
SUITES = json.loads(LAB.read_text())["suites"]


@pytest.mark.lab
@pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")
@pytest.mark.parametrize(
    ("suite", "name", "parameter_set", "sizes"),
    [
        ("kem-harness", "kem-wolfssl-5.9.2-avx2", "768", (1184, 1088)),
        ("kem-harness", "kem-liboqs-0.17.0", "768", (1184, 1088)),
        ("sig-wycheproof", "sig-ml-dsa-0.1.3", "65", (1952, 3309)),
        ("sig-wycheproof", "sig-liboqs-0.17.0", "65", (1952, 3309)),
        ("sig-slhdsa", "sig-slh-dsa-0.2.0", "SHA2-128f", (32, 17088)),
        ("sig-slhdsa", "slh-liboqs-0.17.0", "SHA2-128f", (32, 17088)),
    ],
)
def test_lab_library_is_measured(
    suite: str, name: str, parameter_set: str, sizes: tuple[int, int]
) -> None:
    target = f"{SUITES[suite]['prefix']}:{SUITES[suite]['targets'][name]['harness']}"
    (r,) = bench.run([target], [parameter_set], seconds=0).results
    assert r.note is None
    assert len(r.operations) == 3
    assert all(op.stats.minimum > 0 for op in r.operations)
    assert tuple(r.sizes.values()) == sizes
    assert r.peak_kib is not None
