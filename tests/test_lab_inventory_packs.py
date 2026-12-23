"""The inventory packs against the docker lab, checked against lab/ground_truth.json.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest

from pqlatte.builtin_packs import ssh_inventory, tls_inventory
from pqlatte.classical import Family, Role
from pqlatte.packs import load_packs
from pqlatte.report import classical_uses
from pqlatte.scan import run_pack

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

LAB = Path(__file__).parents[1] / "lab"
SUITES: dict[str, dict[str, Any]] = json.loads((LAB / "ground_truth.json").read_text())["suites"]
PACKS = {"tls-inventory": tls_inventory, "ssh-inventory": ssh_inventory}
CASES = [(pack, name) for pack in PACKS for name in sorted(SUITES[pack]["targets"])]


@pytest.mark.parametrize(("pack", "name"), CASES)
def test_ground_truth_names_the_published_port(pack: str, name: str) -> None:
    service = (LAB / "compose.yaml").read_text().split(f"\n  {name}:\n", 1)[1].split("\n\n", 1)[0]
    spec = SUITES[pack]["targets"][name]
    assert f'"127.0.0.1:{spec["port"]}:' in service
    assert set(spec["expect"]) == set(load_packs().packs[pack].default_profiles)


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize(("pack", "name"), CASES)
def test_pack_matches_ground_truth(pack: str, name: str) -> None:
    spec = SUITES[pack]["targets"][name]
    run = run_pack(load_packs().packs[pack], f"127.0.0.1:{spec['port']}", None, 10)
    assert run.error is None
    assert PACKS[pack].digests(run.checks) == spec["expect"]
    assert [v.id for v in run.vulnerabilities] == spec["vulnerabilities"]


@pytest.mark.lab
@needs_lab
def test_legacy_ssh_server_depends_on_all_three_families() -> None:
    port = SUITES["ssh-inventory"]["targets"]["ssh-legacy"]["port"]
    run = run_pack(load_packs().packs["ssh-inventory"], f"127.0.0.1:{port}", None, 10)
    assert {(u.family, u.role) for u in classical_uses([run])} == {
        (Family.ECC, Role.HOST_KEY),
        (Family.ECC, Role.KEY_EXCHANGE),
        (Family.FFDH, Role.KEY_EXCHANGE),
        (Family.RSA, Role.HOST_KEY),
    }
