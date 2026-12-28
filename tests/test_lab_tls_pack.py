"""The TLS pack against the docker lab, checked against lab/ground_truth.json.

Runs only with the lab up and PQLATTE_LAB=1 (see `make lab-test`).
"""

import json
import os
from pathlib import Path

import jsonschema
import pytest
from typer.testing import CliRunner

from pqlatte.builtin_packs.tls_negotiation import PROFILES, TlsPqNegotiationPack
from pqlatte.cli import EXIT_BELOW_THRESHOLD, app
from pqlatte.engine import aggregate
from pqlatte.engines.openssl import groups_arg
from pqlatte.packs import RunContext
from pqlatte.verdict import Verdict

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

GROUND_TRUTH = Path(__file__).parents[1] / "lab" / "ground_truth.json"
SARIF_SCHEMA = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
# Host ports published in lab/compose.yaml.
PORTS = {
    "tls-pq-only": 14431,
    "tls-pq-tiered": 14432,
    "tls-pq-flat": 14433,
    "tls-classical": 14434,
    "tls-cve-2026-2673": 14435,
    "tls-cve-2026-2673-fixed": 14436,
    "tls-pq-nist-flat": 14437,
    "tls-pq-p384": 14438,
}


def tls_targets() -> dict[str, dict[str, str]]:
    suite = json.loads(GROUND_TRUTH.read_text())["suites"]["tls"]
    return {name: t["verdict"] for name, t in suite["targets"].items()}


def test_every_ground_truth_target_has_a_port() -> None:
    assert set(tls_targets()) == set(PORTS)


def test_pack_profiles_match_the_lab_profiles() -> None:
    suite = json.loads(GROUND_TRUTH.read_text())["suites"]["tls"]["profiles"]
    lab = {n: p["groups"] for n, p in suite.items() if p["role"] == "realistic"}
    pack = {n: groups_arg(o) for n, o in PROFILES.items()}
    # Without any "*" OpenSSL key-shares the first group, like the generic orders.
    assert {n: g if "*" in g else f"*{g}" for n, g in lab.items()} == pack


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


@pytest.mark.lab
@needs_lab
def test_a_server_that_refuses_most_clients_is_still_judged() -> None:
    # tls-pq-1024-only: no group that Chrome offers.
    ctx = RunContext(target="127.0.0.1:14439", peer_profiles=("chrome-158", "go-1.26"))
    chrome, go = TlsPqNegotiationPack().run(ctx)
    assert (chrome.verdict, go.verdict) == (Verdict.SUPPORTED, Verdict.NEGOTIATED)
    assert chrome.reason == "the server refused this client (handshake_failure)"


@pytest.mark.lab
@needs_lab
def test_java_without_ml_kem_is_absent_for_every_client() -> None:
    ctx = RunContext(target="127.0.0.1:14476", peer_profiles=tuple(PROFILES))
    verdict = aggregate(list(TlsPqNegotiationPack().run(ctx)))
    assert verdict.complete
    assert (verdict.floor, verdict.ceiling) == (Verdict.ABSENT, Verdict.ABSENT)


SCOPE = str(Path(__file__).parents[1] / "lab" / "scope.toml")
LEVEL = {"absent": "error", "supported": "warning", "negotiated": "none"}


@pytest.mark.lab
@needs_lab
def test_scan_cli_sarif_matches_ground_truth() -> None:
    targets = [f"127.0.0.1:{PORTS[n]}" for n in sorted(PORTS)]
    args = ["scan", *targets, "-s", SCOPE, "-p", "tls-pq-negotiation", "-f", "sarif"]
    result = CliRunner().invoke(app, [*args, "--fail-under", "negotiated"])
    assert result.exit_code == EXIT_BELOW_THRESHOLD  # flat, classical, CVE and NIST targets
    doc = json.loads(result.stdout)
    jsonschema.Draft4Validator(json.loads(SARIF_SCHEMA.read_text())).validate(doc)
    levels = [r["level"] for r in doc["runs"][0]["results"]]
    assert levels == [LEVEL[tls_targets()[n]["floor"]] for n in sorted(PORTS)]


@pytest.mark.lab
@needs_lab
def test_scan_cli_cbom_lists_the_selected_groups() -> None:
    target = f"127.0.0.1:{PORTS['tls-pq-p384']}"
    args = ["scan", target, "-s", SCOPE, "-p", "tls-pq-negotiation", "-f", "cbom"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert {c["name"] for c in doc["components"]} == {
        f"TLS 1.3 at {target}",
        "SecP384r1MLKEM1024",
        "ML-KEM-1024",
        "secp384r1",
    }
