import socket
import threading
import time
from collections.abc import Iterator

import pytest

from pqlatte import client_fo
from pqlatte.builtin_packs import tls_client_rejection as pack_module
from pqlatte.builtin_packs.tls_client_rejection import TlsClientRejectionPack
from pqlatte.client_fo import ClientScan, Probe, Reaction
from pqlatte.engines import tls13_server
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import RunContext, Surface
from pqlatte.vuln import Severity, Vulnerability

GROUP = "X25519MLKEM768"


def _scan(control: Reaction, *reactions: Reaction) -> ClientScan:
    level = client_fo.level_of(GROUP)
    chosen = client_fo.probes(level, max(len(reactions), 1))
    results = tuple(
        Probe(position=pos, mask=mask, reaction=reaction)
        for (pos, mask), reaction in zip(chosen, reactions, strict=False)
    )
    return ClientScan(group=GROUP, level=level, control=control, results=results)


def test_the_pack_describes_itself() -> None:
    info = TlsClientRejectionPack.info
    assert info.surfaces == frozenset({Surface.TLS_CLIENT})
    assert TlsClientRejectionPack.opt_in
    assert TlsClientRejectionPack.default_port == 4433
    assert TlsClientRejectionPack.accepts("client:127.0.0.1:4433")
    assert not TlsClientRejectionPack.accepts("127.0.0.1:443")


def test_a_client_that_rejects_everything_passes() -> None:
    evidence = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.ABORTED, Reaction.ABORTED))
    assert evidence.outcome is Outcome.PASSED
    assert evidence.kind is EvidenceKind.REJECTION
    assert "2 changed ciphertexts, all rejected" in evidence.summary


def test_a_client_that_accepts_one_fails_and_says_where() -> None:
    evidence = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.ABORTED, Reaction.FINISHED))
    assert evidence.outcome is Outcome.FAILED
    assert "implicit rejection broken" in evidence.summary
    assert str(client_fo.probes(768, 2)[1][0]) in evidence.summary


def test_a_client_that_stops_answering_does_not_pass() -> None:
    silent = pack_module._evidence(_scan(Reaction.FINISHED, *[Reaction.UNCLEAR] * 8))
    assert (silent.outcome, silent.kind) == (Outcome.OBSERVED, EvidenceKind.ERROR)
    assert "not checked, no clear answer to 8 changed ciphertexts" in silent.summary
    partly = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.ABORTED, Reaction.UNCLEAR))
    assert (partly.outcome, partly.kind) == (Outcome.OBSERVED, EvidenceKind.REJECTION)
    assert "1 of 2 changed ciphertexts rejected, no clear answer to 1" in partly.summary
    broken = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.FINISHED, Reaction.UNCLEAR))
    assert broken.outcome is Outcome.FAILED


def test_without_a_control_handshake_nothing_is_claimed() -> None:
    evidence = pack_module._evidence(_scan(Reaction.UNCLEAR))
    assert evidence.outcome is Outcome.OBSERVED
    assert evidence.kind is EvidenceKind.ERROR
    assert "not checked" in evidence.summary


def test_the_vulnerability_names_the_group_and_is_high() -> None:
    failed = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.FINISHED))
    vuln = pack_module._vulnerability("client:127.0.0.1:4433", [failed])
    assert isinstance(vuln, Vulnerability)
    assert vuln.severity is Severity.HIGH
    assert vuln.id == "mlkem-client-rejection"
    assert GROUP in vuln.title


def test_unknown_peer_profiles_are_refused() -> None:
    ctx = RunContext(target="client:127.0.0.1:4433", peer_profiles=("X25519",))
    with pytest.raises(ValueError, match="unknown peer profiles"):
        list(TlsClientRejectionPack().run(ctx))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def _knock(port: int, times: int) -> threading.Thread:
    """A client that only connects, for a run whose handshakes are stubbed.

    The pack binds after this starts, so each knock keeps trying until someone
    is listening.
    """

    def connect() -> None:
        deadline = time.monotonic() + 10
        for _ in range(times):
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        break
                except OSError:
                    time.sleep(0.02)

    thread = threading.Thread(target=connect, daemon=True)
    thread.start()
    return thread


def _run(
    monkeypatch: pytest.MonkeyPatch, answers: list[tls13_server.Outcome], probes: int = 2
) -> list[object]:
    calls: list[tuple[int, int] | None] = []

    def fake_handshake(
        conn: socket.socket,
        group: str,
        probe: tuple[int, int] | None,
        certificate: tls13_server.Certificate | None = None,
    ) -> tls13_server.Outcome:
        calls.append(probe)
        return answers[len(calls) - 1]

    monkeypatch.setattr(tls13_server, "handshake", fake_handshake)
    port = _free_port()
    thread = _knock(port, len(answers))
    ctx = RunContext(target=f"client:127.0.0.1:{port}", peer_profiles=(GROUP,), timeout_s=5.0)
    results = list(TlsClientRejectionPack(probes=probes).run(ctx))
    thread.join(5)
    monkeypatch.setattr(pack_module, "_CALLS", calls, raising=False)
    return [*results, calls]


def test_a_run_against_a_correct_client_yields_one_passed_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = [
        tls13_server.Outcome(Reaction.FINISHED, "control"),
        tls13_server.Outcome(Reaction.ABORTED, "no"),
        tls13_server.Outcome(Reaction.ABORTED, "no"),
    ]
    *results, calls = _run(monkeypatch, answers)
    assert len(results) == 1
    evidence = results[0]
    assert isinstance(evidence, Evidence)
    assert evidence.outcome is Outcome.PASSED
    assert calls == [None, *client_fo.probes(768, 2)]


def test_a_run_against_a_broken_client_also_yields_a_vulnerability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = [
        tls13_server.Outcome(Reaction.FINISHED, "control"),
        tls13_server.Outcome(Reaction.ABORTED, "no"),
        tls13_server.Outcome(Reaction.FINISHED, "took it"),
    ]
    *results, _ = _run(monkeypatch, answers)
    assert len(results) == 2
    assert isinstance(results[0], Evidence)
    assert results[0].outcome is Outcome.FAILED
    assert isinstance(results[1], Vulnerability)
    assert results[1].severity is Severity.HIGH


def test_a_failed_control_stops_the_run_before_any_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = [tls13_server.Outcome(Reaction.NO_PQ_SHARE, "no share")]
    *results, calls = _run(monkeypatch, answers)
    assert calls == [None]
    assert isinstance(results[0], Evidence)
    assert results[0].outcome is Outcome.OBSERVED
    assert len(results) == 1


def test_a_client_that_never_connects_leaves_the_check_unclear() -> None:
    port = _free_port()
    ctx = RunContext(target=f"client:127.0.0.1:{port}", peer_profiles=(GROUP,), timeout_s=0.3)
    results = list(TlsClientRejectionPack(probes=1).run(ctx))
    assert len(results) == 1
    evidence = results[0]
    assert isinstance(evidence, Evidence)
    assert evidence.outcome is Outcome.OBSERVED
    assert "not checked" in evidence.summary


def _profiles() -> Iterator[str]:
    yield from TlsClientRejectionPack.default_profiles


def test_the_default_profile_is_a_group_the_server_can_answer() -> None:
    assert set(_profiles()) <= set(tls13_server.groups())
