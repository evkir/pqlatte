import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from pqlatte.engines import EngineUnavailable
from pqlatte.engines.tlsfuzzer import ENV_COMMAND, TlsFuzzerEngine


@pytest.fixture
def script(tmp_path: Path) -> Callable[[str], str]:
    def make(body: str) -> str:
        path = tmp_path / "fuzz er"
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return f"'{path}' first"

    return make


def test_engine_passes_the_probes_and_reads_the_result(script: Callable[[str], str]) -> None:
    command = script('echo "$*: args ..."; echo OK; exit 1')
    got = TlsFuzzerEngine(command).run("h", 1, ["a: b", "c: d"], 1)
    assert got == {"first -h h -p 1 -n 0 --no-fuzz a: b c: d: args": None}


def test_engine_keeps_what_was_printed_before_the_limit(
    script: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pqlatte.engines.tlsfuzzer.STARTUP_S", 0.5)
    command = script('echo "a: b ..."; echo OK; echo "c: d ..."; exec sleep 5')
    got = TlsFuzzerEngine(command).run("h", 1, ["a: b"], 0.1)
    assert got == {"a: b": None, "c: d": "no result"}


def test_engine_without_results_reports_why(script: Callable[[str], str]) -> None:
    command = script("echo 'ValueError: kyber-py library missing!' >&2; exit 1")
    with pytest.raises(EngineUnavailable, match="kyber-py library missing"):
        TlsFuzzerEngine(command).run("h", 1, ["a: b"], 1)


def test_engine_configuration_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_COMMAND, raising=False)
    with pytest.raises(EngineUnavailable, match="not configured"):
        TlsFuzzerEngine()
    with pytest.raises(EngineUnavailable, match="bad PQLATTE_TLSFUZZER"):
        TlsFuzzerEngine("'open")
    with pytest.raises(EngineUnavailable, match="cannot start"):
        TlsFuzzerEngine("/nonexistent/tlsfuzzer").run("h", 1, ["a: b"], 1)


def test_engine_refuses_ipv6() -> None:
    with pytest.raises(ValueError, match="IPv4 only"):
        TlsFuzzerEngine("true").run("::1", 1, ["a: b"], 1)
