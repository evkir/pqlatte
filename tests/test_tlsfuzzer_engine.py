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
    got = TlsFuzzerEngine(command).run("example.com", 1, ["a: b", "c: d"], 1)
    key = "first -h example.com -p 1 -n 0 --no-fuzz --sni example.com a: b c: d: args"
    assert got == {key: None}


def test_engine_sends_sni_for_a_host_name_but_not_for_an_ip(
    script: Callable[[str], str],
) -> None:
    command = script('echo "$*: args ..."; echo OK; exit 1')
    name = next(iter(TlsFuzzerEngine(command).run("host.test", 443, ["a: b"], 1)))
    assert "--sni host.test" in name
    for ip in ("203.0.113.9", "2001:db8::1"):
        got = next(iter(TlsFuzzerEngine(command).run(ip, 443, ["a: b"], 1)))
        assert "--sni" not in got
        assert f"-h {ip}" in got


def test_engine_stays_with_the_address_that_works(script: Callable[[str], str]) -> None:
    answer = 'case "$*" in *192.0.2.2*) echo OK;; *) echo FAIL;; esac; exit 1'
    engine = TlsFuzzerEngine(script(f'echo "$3 ${{10}}: args ..."; {answer}'))
    engine.addresses = ("192.0.2.1", "192.0.2.2")
    assert engine.run("a.test", 1, ["a: b"], 1) == {"192.0.2.2 a.test: args": None}
    assert list(engine.addresses) == ["192.0.2.2"]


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
