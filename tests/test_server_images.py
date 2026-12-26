"""tools/server_images.py without Docker: its table must not claim more than a run says."""

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

PATH = Path(__file__).parents[1] / "tools" / "server_images.py"


@pytest.fixture(scope="module")
def tool() -> Any:
    spec = importlib.util.spec_from_file_location("server_images", PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_image_has_a_setup_whose_files_exist(tool: Any, tmp_path: Path) -> None:
    tool.prepare(tmp_path)
    for image in tool.IMAGES:
        setup = tool.SETUPS[tool.name(image)]
        text = " ".join((setup.command, setup.options.replace("{t}", "/t"), *tool.FILES.values()))
        for file in re.findall(r"/t/([\w.]+)", text):
            assert (tmp_path / file).exists(), (image, file)
    assert tool.name("valkey/valkey@sha256:00") == "valkey/valkey"


@pytest.mark.parametrize(
    ("verdicts", "text"),
    [
        ({"a": "verified", "b": "negotiated"}, "all"),
        ({"a": "verified", "b": "supported"}, "all but b"),
        ({"a": "absent", "b": "inconclusive"}, "none"),
    ],
)
def test_clients(tool: Any, verdicts: dict[str, str], text: str) -> None:
    assert tool.clients({"verdict": {"per_peer": verdicts}}) == text


def test_library(tool: Any) -> None:
    found = {
        "kind": "library",
        "outcome": "observed",
        "summary": "nginx (pid 7) runs /lib/libcrypto.so.3, openssl-3.5.10",
        "artifact_sha256": "ab" * 32,
    }
    passed = {"kind": "kat", "outcome": "passed", "summary": "ML-KEM-768: all passed"}
    failed = {"kind": "kat", "outcome": "failed", "summary": "ML-KEM-768: 2 failed"}
    why = {
        "kind": "error",
        "outcome": "observed",
        "summary": "server library: not checked, x (pid 7) y (harness exited (rc=2)): z",
    }
    good = "**correct**: OpenSSL 3.5.10, `abababababab`"
    assert tool.library({"checks": [found, passed]}) == good
    note = " (built for musl, tested on this machine's C library), openssl"
    alpine = found | {"summary": str(found["summary"]).replace(", openssl", note)}
    assert tool.library({"checks": [alpine, passed]}) == good
    assert tool.library({"checks": [found, passed, failed]}) == "**wrong**: ML-KEM-768: 2 failed"
    assert tool.library({"checks": [why]}) == "not checked, x y"
    assert tool.library({"checks": [found, passed, why]}) == "not checked, x y"
