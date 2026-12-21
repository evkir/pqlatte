"""The TLS pack against the docker lab, checked against lab/ground_truth.json.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path

import pytest

from pqlatte.builtin_packs.tls_negotiation import PROFILES, TlsPqNegotiationPack
from pqlatte.engine import aggregate
from pqlatte.packs import RunContext
from pqlatte.verdict import Verdict

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

GROUND_TRUTH = Path(__file__).parents[1] / "lab" / "ground_truth.json"
# Host ports published in lab/compose.yaml.
PORTS = {
    "tls-pq-only": 14431,
    "tls-pq-tiered": 14432,
    "tls-pq-flat": 14433,
    "tls-classical": 14434,
    "tls-cve-2026-2673": 14435,
    "tls-cve-2026-2673-fixed": 14436,
}


def tls_targets() -> dict[str, dict[str, str]]:
    suite = json.loads(GROUND_TRUTH.read_text())["suites"]["tls"]
    return {name: t["verdict"] for name, t in suite["targets"].items()}


def test_every_ground_truth_target_has_a_port() -> None:
    assert set(tls_targets()) == set(PORTS)


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize("name", sorted(PORTS))
def test_pack_matches_ground_truth(name: str) -> None:
    expected = tls_targets()[name]
    ctx = RunContext(target=f"127.0.0.1:{PORTS[name]}", peer_profiles=tuple(PROFILES))
    verdict = aggregate(list(TlsPqNegotiationPack().run(ctx)))
    assert verdict.complete
    assert (verdict.floor, verdict.ceiling) == (
        Verdict(expected["floor"]),
        Verdict(expected["ceiling"]),
    )
