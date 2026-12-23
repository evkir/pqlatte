"""The files under examples/ work as their documentation says."""

import sys
from pathlib import Path

from pqlatte.packs import load_packs
from pqlatte.report import PackRun
from pqlatte.scan import run_pack

EXAMPLES = Path(__file__).parents[1] / "examples"
HARNESS = f"{sys.executable} {EXAMPLES / 'harness' / 'pyca_harness.py'}"


def outcomes(run: PackRun) -> dict[str, str]:
    assert run.error is None
    return {str(c.data["level"]): c.outcome.value for c in run.checks}


def test_kem_harness_passes_what_the_library_has() -> None:
    pack = load_packs().packs["mlkem-wycheproof"]
    run = run_pack(pack, f"harness:{HARNESS} kem", None, 20)
    assert outcomes(run) == {"512": "observed", "768": "passed", "1024": "passed"}
    assert not run.vulnerabilities


def test_kem_harness_cannot_encapsulate_so_rejection_is_not_checked() -> None:
    pack = load_packs().packs["mlkem-implicit-rejection"]
    run = run_pack(pack, f"harness:{HARNESS} kem", ["768"], 20)
    assert run.checks_state == "unchecked"


def test_signature_harness_verifies_but_does_not_sign() -> None:
    pack = load_packs().packs["mldsa-wycheproof"]
    run = run_pack(pack, f"sig-harness:{HARNESS} sig", None, 20)
    assert outcomes(run) == {"44": "passed", "65": "passed", "87": "passed"}
    assert all("signing not checked" in c.summary for c in run.checks)


def test_signature_harness_has_no_slh_dsa() -> None:
    pack = load_packs().packs["slhdsa-checks"]
    run = run_pack(pack, f"sig-harness:{HARNESS} sig", ["SHA2-128f"], 20)
    assert run.checks_state == "unchecked"
