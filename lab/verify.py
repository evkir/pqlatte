#!/usr/bin/env python3
"""Check the lab against its ground truth.

Handshake suites (tls, ssh): for every target and peer profile, run one
handshake through the suite's lab client, compare the raw observation with
ground_truth.json, then build verdicts with pqlatte's own classifier and
engine and compare those too. One-shot suites (kem): run each target's
probe once, compare its output and the implicit-rejection outcome. Harness
suites (kem-harness): run the suite's pack against each target's harness
command and compare every level's digest and the vulnerability flag.
Exit 0 only if everything matches; exit 2 if the lab is not running.

Usage (from the repo root, lab running):  python lab/verify.py
"""

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pqlatte import kem, ssh, tls
from pqlatte.builtin_packs._harness import level_digests
from pqlatte.engine import aggregate
from pqlatte.evidence import Finding
from pqlatte.packs import load_packs
from pqlatte.scan import run_pack
from pqlatte.tls import Observation, classify
from pqlatte.verdict import Verdict

LAB = Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(LAB / "compose.yaml")]
PARSERS: dict[str, Callable[[str, str, tuple[str, ...]], Observation]] = {
    "tls": tls.parse_probe,
    "ssh": ssh.parse_probe,
}


def running_services() -> set[str]:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [*COMPOSE, "ps", "--status", "running", "--services"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return set(out.stdout.split())


def probe(client: str, target: str, port: str, offer: str) -> str:
    # --no-deps and pull_policy=never: a probe must never trigger a build or pull.
    cmd = [*COMPOSE, "run", "--rm", "-q", "--no-deps", client, target, port, offer]
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            cmd, capture_output=True, text=True, timeout=30, check=False
        )
    except subprocess.TimeoutExpired:
        return "<probe timed out after 30s>"
    lines = out.stdout.strip().splitlines()
    return lines[-1] if lines else f"<no output, rc={out.returncode}: {out.stderr.strip()[:200]}>"


def run_oneshot(target: str) -> list[str]:
    cmd = [*COMPOSE, "run", "--rm", "-q", "--no-deps", target]
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            cmd, capture_output=True, text=True, timeout=120, check=False
        )
    except subprocess.TimeoutExpired:
        return ["<probe timed out after 120s>"]
    lines = out.stdout.strip().splitlines()
    return lines or [f"<no output, rc={out.returncode}: {out.stderr.strip()[:200]}>"]


def verify_oneshot(suite: dict[str, Any]) -> int:
    failures = 0
    for target, spec in suite["targets"].items():
        lines = run_oneshot(target)
        env, body = (lines[0], lines[1:]) if lines[0].startswith("cpu ") else ("", lines)
        if suite.get("requires") and env != suite["requires"]:
            print(
                f"BAD {target:<26} host {env or 'unknown'}, ground truth needs {suite['requires']}"
            )
            failures += 1
            continue
        want: list[str] = spec["expect"]
        for i in range(max(len(body), len(want))):
            got = body[i] if i < len(body) else "<missing>"
            exp = want[i] if i < len(want) else "<none>"
            failures += got != exp
            hint = "" if got == exp else f"  want {exp}"
            print(f"{'ok ' if got == exp else 'BAD'} {target:<26} {got}{hint}")
        try:
            results = [kem.parse_line(b) for b in body]
            vuln = kem.find_vulnerability(target, results, engine=target)
            outcome = "ok" if vuln is None else "broken"
        except ValueError as exc:
            outcome = f"unparseable ({exc})"
        good = outcome == spec["implicit_rejection"]
        failures += not good
        hint = "" if good else f"  want {spec['implicit_rejection']}"
        print(f"{'ok ' if good else 'BAD'} {target:<26} implicit rejection {outcome}{hint}")
    return failures


def host_has_avx2() -> bool:
    try:
        return " avx2" in Path("/proc/cpuinfo").read_text()
    except OSError:
        return False


def verify_harness(suite: dict[str, Any]) -> int:
    if suite.get("requires") == "cpu avx2=1" and not host_has_avx2():
        print(f"BAD {'kem-harness':<26} host has no AVX2, ground truth needs it")
        return 1
    pack = load_packs().packs[suite["pack"]]
    failures = 0
    for target, spec in suite["targets"].items():
        run = run_pack(pack, f"harness:{spec['harness']}", None, 60)
        if run.error is not None:
            print(f"BAD {target:<26} pack error: {run.error}")
            failures += 1
            continue
        got = level_digests(run.checks)
        for level, want in spec["expect"].items():
            line = got.get(level, "<missing>")
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            print(f"{'ok ' if line == want else 'BAD'} {target:<26} {level:<5} {line}{hint}")
        vulnerable = bool(run.vulnerabilities)
        good = vulnerable == spec["vulnerable"]
        failures += not good
        hint = "" if good else f"  want vulnerable={spec['vulnerable']}"
        print(f"{'ok ' if good else 'BAD'} {target:<26} vulnerable={vulnerable}{hint}")
    return failures


def verify_suite(name: str, suite: dict[str, Any]) -> int:
    if suite.get("mode") == "oneshot":
        return verify_oneshot(suite)
    if suite.get("mode") == "harness":
        return verify_harness(suite)
    parse = PARSERS[name]
    profiles: dict[str, dict[str, str]] = suite["profiles"]
    forced = [p for p, v in profiles.items() if v["role"] == "forced"]
    if len(forced) != 1:
        print(f"{name}: exactly one forced profile required", file=sys.stderr)
        return 1
    failures = 0
    for target, spec in suite["targets"].items():
        obs: dict[str, Observation] = {}
        for prof_name, prof in profiles.items():
            line = probe(suite["client"], target, suite["port"], prof["groups"])
            want = spec["expect"][prof_name]
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            mark = "ok " if line == want else "BAD"
            print(f"{mark} {target:<26} {prof_name:<16} {line}{hint}")
            if line.startswith("ok="):
                offered = tuple(prof["groups"].split(suite["separator"]))
                obs[prof_name] = parse(line, prof_name, offered)

        f_obs = obs.get(forced[0])
        pq_capable = None if f_obs is None else f_obs.pq_selected
        findings: list[Finding] = [
            classify(target, obs[n], pq_capable)
            for n, p in profiles.items()
            if p["role"] == "realistic" and n in obs
        ]
        if not findings:
            print(f"BAD {target:<26} verdict: no realistic observations")
            failures += 1
            continue
        tv = aggregate(findings)
        want_floor = Verdict(spec["verdict"]["floor"])
        want_ceiling = Verdict(spec["verdict"]["ceiling"])
        good = tv.floor is want_floor and tv.ceiling is want_ceiling and tv.complete
        failures += not good
        hint = "" if good else f"  want {want_floor}..{want_ceiling} complete=True"
        print(f"{'ok ' if good else 'BAD'} {target:<26} verdict {tv.floor}..{tv.ceiling}{hint}")
    return failures


def main() -> int:
    truth = json.loads((LAB / "ground_truth.json").read_text())
    suites: dict[str, dict[str, Any]] = truth["suites"]
    handshake = {n: s for n, s in suites.items() if s.get("mode") not in {"oneshot", "harness"}}
    unknown = sorted(set(handshake) - set(PARSERS))
    if unknown:
        print(f"no parser for suite(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    wanted = {t for s in handshake.values() for t in s["targets"]}
    missing = sorted(wanted - running_services())
    if missing:
        print(f"lab not running: {', '.join(missing)}", file=sys.stderr)
        print(
            "start it with: docker compose -f lab/compose.yaml up -d --build --wait",
            file=sys.stderr,
        )
        return 2
    failures = sum(verify_suite(name, suite) for name, suite in suites.items())
    print(f"\n{'PASS' if failures == 0 else 'FAIL'}: {failures} mismatch(es)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
