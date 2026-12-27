"""ssh-client-rejection against the lab's client images, checked against ground truth.

The pack listens and the image connects to it, once per key exchange, so each
case starts the pack in a thread and then runs the client. Needs the client
images built, an AVX2 host for the affected build, and PQLATTE_LAB=1
(`make lab-test`).
"""

import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from pqlatte.builtin_packs.ssh_client_rejection import digests
from pqlatte.packs import load_packs
from pqlatte.report import PackRun
from pqlatte.scan import run_pack

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")

SUITE: dict[str, Any] = json.loads(
    (Path(__file__).parents[1] / "lab" / "ground_truth.json").read_text()
)["suites"]["ssh-client-rejection"]
TARGETS = sorted(SUITE["targets"])


def test_the_suite_names_an_installed_pack_and_the_images_it_needs() -> None:
    assert SUITE["mode"] == "client"
    assert SUITE["pack"] in load_packs().packs
    assert SUITE["connections"] >= 2  # a control exchange and at least one probe
    assert all("image" in spec for spec in SUITE["targets"].values())


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def _listening(port: int, deadline: float) -> bool:
    """Wait for the bind without connecting: a stray connection would use up
    one of the exchanges the pack is waiting for.
    """
    wanted = f":{port:04X}"
    while time.monotonic() < deadline:
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[1].endswith(wanted) and fields[3] == "0A":
                return True
        time.sleep(0.05)
    return False


@pytest.mark.lab
@needs_lab
@pytest.mark.parametrize("name", TARGETS)
def test_the_client_answers_as_the_ground_truth_says(name: str) -> None:
    spec = SUITE["targets"][name]
    pack = load_packs().packs[SUITE["pack"]]
    port = _free_port()
    runs: list[PackRun] = []

    def serve() -> None:
        runs.append(run_pack(pack, f"client:127.0.0.1:{port}", spec["profiles"], 60))

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        assert _listening(port, time.monotonic() + 30), "the pack never bound the port"
        argv = [x.format(port=port, image=spec["image"]) for x in SUITE["client"]]
        for _ in range(SUITE["connections"]):
            # A probed exchange is meant to fail, so the exit code says nothing.
            subprocess.run(argv, capture_output=True, timeout=120, check=False)
    finally:
        thread.join(120)

    assert runs, "the pack did not finish"
    run = runs[0]
    assert run.error is None
    assert digests(run.checks) == spec["expect"]
    assert [v.id for v in run.vulnerabilities] == spec["vulnerabilities"]
