"""The JSON schema refuses what the models refuse, and nothing else."""

import copy
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import jsonschema
import pytest
from pydantic import BaseModel, ValidationError

from pqlatte.claim_checks import ClaimResult
from pqlatte.evidence import Finding
from pqlatte.report import PackRun
from pqlatte.vuln import Vulnerability

Raw = dict[str, Any]


def evidence(kind: str, outcome: str = "observed") -> Raw:
    return {
        "kind": kind,
        "engine": "e",
        "summary": "s",
        "outcome": outcome,
        "data": {},
        "artifact_sha256": None,
        "observed_at": datetime(2026, 12, 28, tzinfo=UTC).isoformat(),
    }


WIRE = evidence("selected_group")
KAT = evidence("kat", "passed")
WRONG = evidence("rejection", "failed")


def finding(verdict: str, *found: Raw, reason: str | None = None) -> Raw:
    return {
        "target": "t",
        "peer_profile": "c",
        "verdict": verdict,
        "evidence": list(found),
        "reason": reason,
    }


def judged(verdict: str) -> Raw:
    return {
        "target": "t",
        "floor": verdict,
        "ceiling": verdict,
        "complete": True,
        "per_peer": {"c": verdict},
    }


def vulnerability(*found: Raw, **fields: Any) -> Raw:
    return {
        "id": "some-bug",
        "title": "t",
        "target": "t",
        "severity": "low",
        "evidence": list(found),
        "cves": ["CVE-2026-10097"],
        "references": [],
        **fields,
    }


def run(**fields: Any) -> Raw:
    return {
        "pack": "p",
        "pack_version": "1",
        "target": "t",
        "findings": [],
        "verdict": None,
        "checks": [],
        "vulnerabilities": [],
        "error": None,
        **fields,
    }


def claim(verdict: str, *found: Raw, check: str | None = "pq-only") -> Raw:
    return {
        "claim": {"id": "a", "says": "s", "check": check, "target": check and "host"},
        "verdict": verdict,
        "reason": "r",
        "evidence": list(found),
        "limits": None,
        "repeat": None,
    }


CASES: list[tuple[type[BaseModel], Raw, bool]] = [
    (Finding, finding("absent", evidence("error")), True),
    (Finding, finding("absent"), False),
    (Finding, finding("negotiated", WIRE), True),
    (Finding, finding("negotiated", KAT), False),
    (Finding, finding("negotiated", evidence("selected_group", "failed")), False),
    (Finding, finding("verified", WIRE, KAT), True),
    (Finding, finding("verified", WIRE), False),
    (Finding, finding("verified", KAT), False),
    (Finding, finding("verified", WIRE, evidence("kat")), False),
    (Finding, finding("verified", WIRE, evidence("input_validation", "passed")), False),
    (Finding, finding("verified", WIRE, KAT, WRONG), False),
    (Finding, finding("inconclusive", reason="no answer"), True),
    (Finding, finding("inconclusive", WIRE), False),
    (Finding, finding("inconclusive", WIRE, reason=""), False),
    (Finding, finding("fine", WIRE), False),
    (Vulnerability, vulnerability(KAT, WRONG), True),
    (Vulnerability, vulnerability(KAT), False),
    (Vulnerability, vulnerability(), False),
    (Vulnerability, vulnerability(WRONG, id="Some Bug"), False),
    (Vulnerability, vulnerability(WRONG, cves=["10097"]), False),
    (PackRun, run(checks=[KAT]), True),
    (PackRun, run(findings=[finding("negotiated", WIRE)], verdict=judged("negotiated")), True),
    (PackRun, run(error="crashed"), True),
    (PackRun, run(), False),
    (PackRun, run(error="crashed", checks=[KAT]), False),
    (PackRun, run(error="crashed", verdict=judged("absent")), False),
    (PackRun, run(error="crashed", vulnerabilities=[vulnerability(WRONG)]), False),
    (PackRun, run(checks=[KAT], note="n"), False),
    (ClaimResult, claim("confirmed", WIRE), True),
    (ClaimResult, claim("confirmed"), False),
    (ClaimResult, claim("refuted"), False),
    (ClaimResult, claim("inconclusive"), True),
    (ClaimResult, claim("not-testable", check=None), True),
    (ClaimResult, claim("not-testable"), False),
    (ClaimResult, claim("inconclusive", check=None), False),
]


@pytest.mark.parametrize(("model", "raw", "good"), CASES)
def test_schema_and_model_agree(model: type[BaseModel], raw: Raw, good: bool) -> None:
    before = copy.deepcopy(raw)
    schema = model.model_json_schema(mode="serialization")
    accepted: Callable[..., bool] = jsonschema.Draft202012Validator(schema).is_valid
    assert accepted(raw) is good
    if good:
        model.model_validate(raw)
    else:
        with pytest.raises(ValidationError):
            model.model_validate(raw)
    assert raw == before
