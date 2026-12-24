"""lab/claims.toml against the docker lab: true and false claims are told apart.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import os
from pathlib import Path

import pytest

from pqlatte.claim_checks import RULES, check_claims
from pqlatte.claims import load_claims
from pqlatte.scope import load_scope

ROOT = Path(__file__).parents[1]
LAB = ROOT / "lab"
TRUTH = {
    "hybrid-by-default": "confirmed",
    "hybrid-everywhere": "refuted",
    "no-classical-fallback": "refuted",
    "cnsa-only": "confirmed",
    "ml-kem-1024": "refuted",
    "modern-tls": "refuted",
    "ml-dsa-certificate": "confirmed",
    "sound-library": "refuted",
    "ssh-hybrid": "refuted",
    "ssh-port-is-tls": "inconclusive",
    "trained-staff": "not-testable",
}


def test_the_lab_claims_use_every_check() -> None:
    claims = load_claims(LAB / "claims.toml").file.claim
    assert [c.id for c in claims] == list(TRUTH)
    assert {c.check for c in claims} - {None} == set(RULES)


def test_the_example_uses_every_check_too() -> None:
    claims = load_claims(ROOT / "examples" / "claims.toml").file.claim
    assert {c.check for c in claims} - {None} == set(RULES)


@pytest.mark.lab
@pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")
def test_claims_match_ground_truth() -> None:
    report = check_claims(load_claims(LAB / "claims.toml"), load_scope(LAB / "scope.toml"))
    assert {r.claim.id: r.verdict.value for r in report.results} == TRUTH
