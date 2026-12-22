"""Static checks of the local-agent sandbox policy (agent/)."""

import json
import re
from pathlib import Path

AGENT = Path(__file__).parents[1] / "agent"


def settings() -> dict[str, list[str] | str]:
    data: dict[str, dict[str, list[str] | str]] = json.loads(
        (AGENT / "managed-settings.json").read_text()
    )
    return data["permissions"]


def test_bypass_mode_is_disabled() -> None:
    assert settings()["disableBypassPermissionsMode"] == "disable"


def test_network_and_push_are_denied() -> None:
    deny = set(settings()["deny"])
    for rule in ("WebFetch", "WebSearch", "Bash(curl *)", "Bash(git push *)", "Bash(ssh *)"):
        assert rule in deny


def test_nothing_is_both_allowed_and_denied() -> None:
    assert not set(settings()["allow"]) & set(settings()["deny"])


def test_runner_protects_the_gate_and_ground_truth() -> None:
    script = (AGENT / "run.sh").read_text()
    m = re.search(r"^protected='(.+)'$", script, re.MULTILINE)
    assert m is not None
    rx = re.compile(m[1])
    for path in (
        ".githooks/pre-commit",
        ".github/workflows/ci.yml",
        "agent/run.sh",
        "Makefile",
        "pyproject.toml",
        "lab/ground_truth.json",
    ):
        assert rx.search(path), path
    for path in ("src/pqlatte/tls.py", "tests/test_tls.py", "README.md", "lab/README.md"):
        assert not rx.search(path), path


def test_image_pins_versions_and_checksums() -> None:
    dockerfile = (AGENT / "Dockerfile").read_text()
    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64} AS node$", dockerfile, re.MULTILINE)
    assert re.search(r"^FROM buildpack-deps:trixie@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE)
    assert re.search(r"^ARG CLAUDE_CODE_VERSION=\d+\.\d+\.\d+$", dockerfile, re.MULTILINE)
    assert "ADD --checksum=sha256:${UV_SHA256}" in dockerfile


def test_runner_tells_claude_code_the_local_context_size() -> None:
    script = (AGENT / "run.sh").read_text()
    assert "context=${AGENT_CONTEXT_TOKENS:-65536}" in script
    assert '-e CLAUDE_CODE_MAX_CONTEXT_TOKENS="$context"' in script
