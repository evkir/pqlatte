#!/usr/bin/env python3
"""Check the lab against its ground truth.

For every target and peer profile, run one handshake through the lab
client, compare the raw observation with ground_truth.json, then build
verdicts with pqlatte's own classifier and engine and compare those too.
Exit code 0 only if everything matches.

Usage (from the repo root, lab running):  python lab/verify.py
"""

import json
import subprocess
import sys
from pathlib import Path

from pqlatte.engine import aggregate
from pqlatte.evidence import Finding
from pqlatte.tls import Observation, classify, parse_probe
from pqlatte.verdict import Verdict

LAB = Path(__file__).resolve().parent
PORT = "4433"
COMPOSE = ["docker", "compose", "-f", str(LAB / "compose.yaml")]


def running_services() -> set[str]:
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [*COMPOSE, "ps", "--status", "running", "--services"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return set(out.stdout.split())


def probe(target: str, groups: str) -> str:
    # --no-deps and pull_policy=never: a probe must never trigger a build or pull.
    cmd = [*COMPOSE, "run", "--rm", "-q", "--no-deps", "client", target, PORT, groups]
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            cmd, capture_output=True, text=True, timeout=30, check=False
        )
    except subprocess.TimeoutExpired:
        return "<probe timed out after 30s>"
    lines = out.stdout.strip().splitlines()
    return lines[-1] if lines else f"<no output, rc={out.returncode}: {out.stderr.strip()[:200]}>"


def main() -> int:
    truth = json.loads((LAB / "ground_truth.json").read_text())
    profiles: dict[str, dict[str, str]] = truth["profiles"]
    forced = [p for p, v in profiles.items() if v["role"] == "forced"]
    if len(forced) != 1:
        print("ground_truth.json must declare exactly one forced profile", file=sys.stderr)
        return 2
    missing = sorted(set(truth["targets"]) - running_services())
    if missing:
        print(f"lab not running: {', '.join(missing)}", file=sys.stderr)
        print(
            "start it with: docker compose -f lab/compose.yaml up -d --build --wait",
            file=sys.stderr,
        )
        return 2
    failures = 0

    for target, spec in truth["targets"].items():
        obs: dict[str, Observation] = {}
        for name, prof in profiles.items():
            line = probe(target, prof["groups"])
            want = spec["expect"][name]
            mark = "ok " if line == want else "BAD"
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            print(f"{mark} {target:<26} {name:<16} {line}{hint}")
            if line.startswith("ok="):
                obs[name] = parse_probe(line, name, tuple(prof["groups"].split(":")))

        f_obs = obs.get(forced[0])
        pq_capable = None if f_obs is None else f_obs.pq_selected
        findings: list[Finding] = [
            classify(target, obs[n], pq_capable)
            for n, p in profiles.items()
            if p["role"] == "realistic" and n in obs
        ]
        tv = aggregate(findings)
        want_floor = Verdict(spec["verdict"]["floor"])
        want_ceiling = Verdict(spec["verdict"]["ceiling"])
        good = tv.floor is want_floor and tv.ceiling is want_ceiling and tv.complete
        failures += not good
        print(
            f"{'ok ' if good else 'BAD'} {target:<26} verdict {tv.floor}..{tv.ceiling}"
            + ("" if good else f"  want {want_floor}..{want_ceiling} complete=True")
        )

    print(f"\n{'PASS' if failures == 0 else 'FAIL'}: {failures} mismatch(es)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
