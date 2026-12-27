#!/usr/bin/env python3
"""Check the lab against its ground truth.

Handshake suites (tls, ssh): for every target and peer profile, run one
handshake through the suite's lab client, compare the raw observation with
ground_truth.json, then build verdicts with pqlatte's own classifier and
engine and compare those too. Harness
suites (kem-harness, sig-wycheproof, sig-slhdsa): run the suite's pack against each target's harness
command and compare every level's digest and the vulnerability flag. Check
suites (tls-key-share, tls-x509, tls-inventory, ssh-inventory,
tls-server-library): run the pack against the server's published port and
compare every profile's digest, the vulnerability ids and, if the pack gives
one, the verdict range. Client suites (tls-client-rejection): the pack
listens, the suite's client container connects to it once per handshake, and
the digest and vulnerability ids are compared the same way.
Exit 0 only if everything matches; exit 2 if the lab is not running.

Usage (lab running):  make verify
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from pqlatte import ssh, tls
from pqlatte.builtin_packs import (
    ssh_client_rejection,
    ssh_inventory,
    tls_client_rejection,
    tls_inventory,
    tls_key_share,
    tls_server_library,
    tls_x509,
)
from pqlatte.builtin_packs._harness import level_digests
from pqlatte.engine import aggregate
from pqlatte.evidence import Evidence, Finding
from pqlatte.packs import load_packs
from pqlatte.report import PackRun
from pqlatte.scan import run_pack
from pqlatte.tls import Observation, classify
from pqlatte.verdict import Verdict

LAB = Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(LAB / "compose.yaml")]
PARSERS: dict[str, Callable[[str, str, tuple[str, ...]], Observation]] = {
    "tls": tls.parse_probe,
    "ssh": ssh.parse_probe,
}
# Pack -> its stable line per peer profile, for suites in "checks" mode.
DIGESTS: dict[str, Callable[[tuple[Evidence, ...]], dict[str, str]]] = {
    "tls-key-share-checks": tls_key_share.digests,
    "tls-x509": tls_x509.digests,
    "tls-inventory": tls_inventory.digests,
    "ssh-inventory": ssh_inventory.digests,
    "tls-server-library": tls_server_library.digests,
    "ssh-client-rejection": ssh_client_rejection.digests,
    "tls-client-rejection": tls_client_rejection.digests,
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

    def check(spec: dict[str, Any]) -> PackRun:
        return run_pack(pack, f"{suite['prefix']}:{spec['harness']}", None, 60)

    # Each target is its own container without a network: safe side by side.
    with ThreadPoolExecutor(max_workers=os.cpu_count()) as pool:
        runs = list(pool.map(check, suite["targets"].values()))
    failures = 0
    for (target, spec), run in zip(suite["targets"].items(), runs, strict=True):
        if run.error is not None:
            print(f"BAD {target:<26} pack error: {run.error}")
            failures += 1
            continue
        got = level_digests(run.checks)
        for level, want in spec["expect"].items():
            line = got.get(level, "<missing>")
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            print(f"{'ok ' if line == want else 'BAD'} {target:<26} {level:<10} {line}{hint}")
        vulnerable = bool(run.vulnerabilities)
        good = vulnerable == spec["vulnerable"]
        failures += not good
        hint = "" if good else f"  want vulnerable={spec['vulnerable']}"
        print(f"{'ok ' if good else 'BAD'} {target:<26} vulnerable={vulnerable}{hint}")
    return failures


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def listening(port: int, deadline: float) -> bool:
    """Wait for the pack to bind, without connecting: a stray connection would
    use up one of the handshakes it is waiting for.
    """
    wanted = f":{port:04X}"
    while time.monotonic() < deadline:
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            # 0A is TCP_LISTEN.
            if fields[1].endswith(wanted) and fields[3] == "0A":
                return True
        time.sleep(0.05)
    return False


def client_hint(done: subprocess.CompletedProcess[str]) -> str:
    """The client's first complaint, so a missing image or a dead container is visible."""
    lines = [x.strip() for x in (done.stderr or done.stdout or "").splitlines() if x.strip()]
    return lines[0][:200] if lines else "(said nothing)"


def serve_once(pack: type[Any], port: int, profiles: list[str], out: list[PackRun]) -> None:
    out.append(run_pack(pack, f"client:127.0.0.1:{port}", profiles, 60))


def verify_client(suite: dict[str, Any]) -> int:
    """Suites whose pack listens and the lab's client connects to it."""
    if suite.get("requires") == "cpu avx2=1" and not host_has_avx2():
        print(f"BAD {suite['pack']:<26} host has no AVX2, ground truth needs it")
        return 1
    pack = load_packs().packs[suite["pack"]]
    failures = 0
    for target, spec in suite["targets"].items():
        before = failures
        port = free_port()
        runs: list[PackRun] = []
        thread = threading.Thread(target=serve_once, args=(pack, port, spec["profiles"], runs))
        thread.start()
        if not listening(port, time.monotonic() + 30):
            print(f"BAD {target:<26} the pack never bound port {port}")
            thread.join(60)
            failures += 1
            continue
        argv = [x.format(port=port, image=spec["image"]) for x in suite["client"]]
        last = None
        for _ in range(suite["connections"]):
            # A probed handshake fails on purpose, so the exit code says nothing.
            last = subprocess.run(  # noqa: S603
                argv, capture_output=True, text=True, timeout=120, check=False
            )
        thread.join(120)
        if not runs:
            print(f"BAD {target:<26} the pack did not finish")
            failures += 1
            continue
        run = runs[0]
        if run.error is not None:
            print(f"BAD {target:<26} pack error: {run.error}")
            failures += 1
            continue
        got = DIGESTS[suite["pack"]](run.checks)
        for group, want in spec["expect"].items():
            line = got.get(group, "<missing>")
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            print(f"{'ok ' if line == want else 'BAD'} {target:<26} {group:<19} {line}{hint}")
        ids = [v.id for v in run.vulnerabilities]
        good = ids == spec["vulnerabilities"]
        failures += not good
        hint = "" if good else f"  want {spec['vulnerabilities']}"
        print(f"{'ok ' if good else 'BAD'} {target:<26} vulnerabilities={ids}{hint}")
        if failures > before and last is not None:
            print(f"    client exit={last.returncode} {client_hint(last)}")
    return failures


def verify_checks(suite: dict[str, Any]) -> int:
    """Suites whose pack tests a running lab server through its published port."""
    for key, value in suite["env"].items():
        os.environ.setdefault(key, value)
    pack = load_packs().packs[suite["pack"]]
    failures = 0
    for target, spec in suite["targets"].items():
        protocol = f"{spec['starttls']}://" if "starttls" in spec else ""
        run = run_pack(pack, f"{protocol}127.0.0.1:{spec['port']}", None, 10)
        if run.error is not None:
            print(f"BAD {target:<26} pack error: {run.error}")
            failures += 1
            continue
        got = DIGESTS[suite["pack"]](run.checks)
        for group, want in spec["expect"].items():
            line = got.get(group, "<missing>")
            failures += line != want
            hint = "" if line == want else f"  want {want}"
            print(f"{'ok ' if line == want else 'BAD'} {target:<26} {group:<19} {line}{hint}")
        ids = [v.id for v in run.vulnerabilities]
        good = ids == spec["vulnerabilities"]
        failures += not good
        hint = "" if good else f"  want {spec['vulnerabilities']}"
        print(f"{'ok ' if good else 'BAD'} {target:<26} vulnerabilities={ids}{hint}")
        if "verdict" in spec:
            tv = run.verdict
            seen = f"{tv.floor}..{tv.ceiling}" if tv and tv.complete else "none or incomplete"
            want = f"{spec['verdict']['floor']}..{spec['verdict']['ceiling']}"
            failures += seen != want
            hint = "" if seen == want else f"  want {want}"
            print(f"{'ok ' if seen == want else 'BAD'} {target:<26} verdict {seen}{hint}")
    return failures


def verify_suite(name: str, suite: dict[str, Any]) -> int:
    if suite.get("mode") == "harness":
        return verify_harness(suite)
    if suite.get("mode") == "checks":
        return verify_checks(suite)
    if suite.get("mode") == "client":
        return verify_client(suite)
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
                # "*" marks the groups that get a key share in OpenSSL lists.
                offered = tuple(prof["groups"].replace("*", "").split(suite["separator"]))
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
    unknown = sorted(n for n, s in suites.items() if "mode" not in s and n not in PARSERS)
    if unknown:
        print(f"no parser for suite(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    served = {"harness", "client"}  # modes whose targets are images, not services
    wanted = {t for s in suites.values() if s.get("mode") not in served for t in s["targets"]}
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
