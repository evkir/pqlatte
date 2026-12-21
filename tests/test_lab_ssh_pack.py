"""The SSH pack against the docker lab, checked against lab/ground_truth.json.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path

import pytest

from pqlatte.builtin_packs.ssh_negotiation import SshPqKexPack
from pqlatte.engine import aggregate
from pqlatte.packs import RunContext
from pqlatte.verdict import Verdict

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

GROUND_TRUTH = Path(__file__).parents[1] / "lab" / "ground_truth.json"
# Host ports published in lab/compose.yaml.
PORTS = {
    "ssh-openssh-9.6": 12221,
    "ssh-openssh-10.6": 12222,
    "ssh-mlkem-only": 12223,
    "ssh-classical": 12224,
}


def ssh_targets() -> dict[str, dict[str, str]]:
    suite = json.loads(GROUND_TRUTH.read_text())["suites"]["ssh"]
    return {name: t["verdict"] for name, t in suite["targets"].items()}


def test_every_ground_truth_target_has_a_port() -> None:
    assert set(ssh_targets()) == set(PORTS)


def test_pack_profiles_match_the_lab_profiles() -> None:
    profiles = json.loads(GROUND_TRUTH.read_text())["suites"]["ssh"]["profiles"]
    for name in SshPqKexPack.default_profiles:
        assert ",".join(SshPqKexPack.profiles[name]) == profiles[name]["groups"]


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize("name", sorted(PORTS))
def test_pack_matches_ground_truth(name: str) -> None:
    expected = ssh_targets()[name]
    ctx = RunContext(target=f"127.0.0.1:{PORTS[name]}", peer_profiles=SshPqKexPack.default_profiles)
    verdict = aggregate(list(SshPqKexPack().run(ctx)))
    assert verdict.complete
    assert (verdict.floor, verdict.ceiling) == (
        Verdict(expected["floor"]),
        Verdict(expected["ceiling"]),
    )
