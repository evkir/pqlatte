"""tools/client_control.py with small clients made here: it must not call silence a rejection."""

import importlib
import socket
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pqlatte.client_fo import Reaction

TOOLS = Path(__file__).parents[1] / "tools"
PROBES = ((960, 1), (1087, 16))
HELLO = "s.sendall(b'x'); s.recv(1)"
# Opens one connection for nothing first, as a browser does.
TWICE = "socket.create_connection(('127.0.0.1', PORT)).close(); s.sendall(b'x'); s.recv(1)"

Run = Callable[[str, Any], Any]


@pytest.fixture
def control(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(TOOLS))
    return importlib.import_module("client_control")


@pytest.fixture
def run(control: Any) -> Run:
    def go(client: str, answer: Any) -> Any:
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = str(listener.getsockname()[1])
            head = "import socket; s = socket.create_connection(('127.0.0.1', PORT)); "
            code = (head + client).replace("PORT", port)

            def start() -> subprocess.Popen[bytes]:
                return subprocess.Popen([sys.executable, "-c", code])

            return control.run(listener, start, answer, PROBES, timeout_s=2.0, client_first=True)

    return go


def _correct(conn: socket.socket, probe: tuple[int, int] | None) -> tuple[Reaction, str]:
    return (Reaction.FINISHED, "ok") if probe is None else (Reaction.ABORTED, "no")


def test_every_probe_follows_an_honest_handshake(control: Any, run: Run) -> None:
    order: list[tuple[int, int] | None] = []

    def answer(conn: socket.socket, probe: tuple[int, int] | None) -> tuple[Reaction, str]:
        order.append(probe)
        return _correct(conn, probe)

    seen = run(HELLO, answer)
    assert order == [None, PROBES[0], None, PROBES[1]]
    assert control.verdict(seen, len(PROBES))


def test_a_connection_without_a_word_is_not_counted(control: Any, run: Run) -> None:
    seen = run(TWICE, _correct)
    assert sum(seen.values()) == 2 * len(PROBES)
    assert control.verdict(seen, len(PROBES))


@pytest.mark.parametrize(
    ("honest", "changed"),
    [
        (Reaction.ABORTED, Reaction.ABORTED),  # breaks off for a reason of its own
        (Reaction.FINISHED, Reaction.FINISHED),  # takes the changed ciphertext
        (Reaction.FINISHED, Reaction.UNCLEAR),  # says nothing
    ],
)
def test_only_a_clear_difference_is_a_good_verdict(
    control: Any, honest: Reaction, changed: Reaction
) -> None:
    seen = Counter({("honest", honest, ""): 2, ("changed", changed, ""): 2})
    assert not control.verdict(seen, 2)


def test_a_run_that_ended_early_is_not_a_good_verdict(control: Any) -> None:
    seen = Counter({("honest", Reaction.FINISHED, ""): 2, ("changed", Reaction.ABORTED, ""): 1})
    assert not control.verdict(seen, 2)


def test_an_unknown_mechanism_is_refused(
    control: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["client_control.py", "tls", "X25519", "true"])
    with pytest.raises(SystemExit):
        control.main()
    assert "unknown mechanism X25519" in capsys.readouterr().err
