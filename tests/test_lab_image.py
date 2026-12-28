"""The container image against the docker lab, checked against lab/ground_truth.json.

The image is run as the documentation says: as the caller, without capabilities.
Needs the image and its name in PQLATTE_IMAGE, the lab up, and PQLATTE_LAB=1 (see
`make image-test`).
"""

import json
import os
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from pqlatte import __version__
from pqlatte.builtin_packs import tls_key_share, tls_server_library
from pqlatte.packs import load_packs
from pqlatte.report import Report
from tests.test_documents import pdf
from tests.test_lab_key_share_pack import SUITE as KEY_SHARE
from tests.test_lab_server_library_pack import SUITE as SERVER_LIBRARY
from tests.test_lab_ssh_pack import PORTS as SSH_PORTS
from tests.test_lab_ssh_pack import ssh_targets
from tests.test_lab_tls_pack import PORTS as TLS_PORTS
from tests.test_lab_tls_pack import tls_targets

ROOT = Path(__file__).parents[1]
IMAGE = os.environ.get("PQLATTE_IMAGE", "")
needs_image = pytest.mark.skipif(
    os.environ.get("PQLATTE_LAB") != "1" or not IMAGE,
    reason="set PQLATTE_LAB=1 and PQLATTE_IMAGE",
)
pytestmark = [pytest.mark.lab, needs_image]


def docker(*args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    argv = ["docker", *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def caller(folder: Path, *options: str) -> list[str]:
    return [
        *("--cap-drop", "ALL", "--security-opt", "no-new-privileges"),
        *("--user", f"{os.getuid()}:{os.getgid()}", "--volume", f"{folder}:/work"),
        *options,
        IMAGE,
    ]


def scan(*args: str) -> tuple[int, dict[str, Any]]:
    # The lab listens on 127.0.0.1 of the host only.
    options = caller(ROOT, "--network", "host")
    ran = docker("run", "--rm", *options, "scan", *args, "-f", "json", "-s", "lab/scope.toml")
    assert ran.stdout, ran.stderr
    report: dict[str, Any] = json.loads(ran.stdout)
    return ran.returncode, report


def test_the_image_holds_this_version() -> None:
    assert docker("run", "--rm", IMAGE, "--version").stdout.strip() == f"pqlatte {__version__}"


@pytest.mark.parametrize(
    ("pack", "ports", "expected"),
    [
        ("tls-pq-negotiation", TLS_PORTS, tls_targets()),
        ("ssh-pq-kex", SSH_PORTS, ssh_targets()),
    ],
    ids=["tls", "ssh"],
)
def test_verdicts_match_ground_truth(
    pack: str, ports: dict[str, int], expected: dict[str, dict[str, str]]
) -> None:
    _, report = scan(*(f"127.0.0.1:{p}" for p in ports.values()), "-p", pack)
    seen = {
        run["target"]: {k: run["verdict"][k] for k in ("floor", "ceiling")}
        for run in report["runs"]
    }
    assert seen == {
        f"127.0.0.1:{port}": {k: expected[name][k] for k in ("floor", "ceiling")}
        for name, port in ports.items()
    }


@pytest.mark.parametrize("target", ["127.0.0.1:14454", "127.0.0.1:12225"])
def test_what_a_distribution_leaves_out_is_still_found(target: str) -> None:
    # tls-legacy and ssh-legacy: SSL 3.0 with RC4, and RSA-1024 with 3des-cbc.
    pack = "tls-inventory" if target.endswith("14454") else "ssh-inventory"
    _, report = scan(target, "-p", pack)
    (run,) = report["runs"]
    assert run["error"] is None
    text = json.dumps(run)
    wanted = ("SSL 3.0", "RC4") if pack == "tls-inventory" else ("3des-cbc", "hmac-md5")
    assert all(x in text for x in wanted)


def test_a_client_can_be_tested_through_a_published_port(tmp_path: Path) -> None:
    pack = "tls-client-rejection"
    assert pack in load_packs().packs
    (tmp_path / "scope.toml").write_text(
        'version = 1\nname = "clients"\nexpires = 2099-12-31\n'
        '[[target]]\nhost = "0.0.0.0"\nports = [4433]\nallow = ["active"]\n'
    )
    options = caller(tmp_path, "--detach", "--publish", "127.0.0.1::4433")
    command = ["scan", "client:0.0.0.0:4433", "-p", pack, "-s", "scope.toml"]
    started = docker("run", *options, *command)
    assert started.returncode == 0, started.stderr
    name = started.stdout.strip()
    try:
        address = docker("port", name, "4433").stdout.split()[0]
        connect = ["run", "--rm", "--network", "host", "--entrypoint", "openssl"]
        connect += ["pqlatte-lab/openssl:3.5.10", "s_client", "-connect", address]
        connect += ["-tls1_3", "-groups", "X25519MLKEM768"]
        deadline = time.monotonic() + 90
        while docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "true":
            assert time.monotonic() < deadline, docker("logs", name).stderr
            docker(*connect)
        printed = docker("logs", name).stdout
        assert "8 changed ciphertexts, all rejected" in printed
        assert docker("wait", name).stdout.strip() == "0"
    finally:
        docker("rm", "--force", name)
    # Written by the caller, not by root.
    assert (tmp_path / "pqlatte-audit.jsonl").stat().st_uid == os.getuid()


# The others are servers that lab/scope.toml does not open to malformed input.
@pytest.mark.parametrize("name", sorted(n for n in KEY_SHARE["targets"] if "wolfssl" in n))
def test_key_share_checks_match_ground_truth(name: str) -> None:
    spec = KEY_SHARE["targets"][name]
    _, report = scan(f"127.0.0.1:{spec['port']}", "-p", KEY_SHARE["pack"])
    (run,) = Report.model_validate(report).runs
    assert run.error is None
    assert tls_key_share.digests(run.checks) == spec["expect"]
    assert [v.id for v in run.vulnerabilities] == spec["vulnerabilities"]


@pytest.mark.parametrize("name", sorted(SERVER_LIBRARY["targets"]))
def test_the_library_of_a_server_on_the_host_is_tested(name: str, tmp_path: Path) -> None:
    if "musl" in name and platform.machine() != "x86_64":
        pytest.skip("musl libraries are tested on x86-64 only")
    spec = SERVER_LIBRARY["targets"][name]
    # As root, so the audit log stays in the container.
    (tmp_path / "scope.toml").write_text(
        'version = 1\nname = "host"\nexpires = 2099-12-31\nconnections_per_minute = 6000\n'
        'audit_log = "/tmp/audit.jsonl"\n'
        f'[[target]]\nhost = "127.0.0.1"\nports = [{spec["port"]}]\n'
    )
    # Exactly the options of docs/methodology/container.md.
    ran = docker(
        *("run", "--rm", "--user", "0", "--pid", "host", "--network", "host"),
        *("--cap-add", "SYS_PTRACE", "--cap-add", "CHECKPOINT_RESTORE"),
        *("--security-opt", "apparmor=unconfined", "--volume", f"{tmp_path}:/work", IMAGE),
        *("scan", f"127.0.0.1:{spec['port']}", "-p", SERVER_LIBRARY["pack"]),
        *("-s", "scope.toml", "-f", "json"),
    )
    assert ran.stdout, ran.stderr
    (run,) = Report.model_validate_json(ran.stdout).runs
    assert run.error is None
    assert tls_server_library.digests(run.checks) == spec["expect"]
    assert [v.id for v in run.vulnerabilities] == spec["vulnerabilities"]
    assert run.verdict is not None
    assert run.verdict.floor.value == spec["verdict"]["floor"]
    assert run.verdict.ceiling.value == spec["verdict"]["ceiling"]


def test_claims_are_drafted_from_a_pdf(tmp_path: Path) -> None:
    (tmp_path / "answers.pdf").write_bytes(pdf("Hybrid key exchange with ML-KEM is on by default."))
    command = ["claims", "draft", "answers.pdf", "--target", "example.com:443", "-o", "claims.toml"]
    ran = docker("run", "--rm", *caller(tmp_path), *command)
    assert ran.returncode == 0, ran.stderr
    assert (
        "Hybrid key exchange with ML-KEM is on by default."
        in (tmp_path / "claims.toml").read_text()
    )
