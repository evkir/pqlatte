import socket
import threading
import time
from collections.abc import Iterator

import pytest

from pqlatte import client_fo
from pqlatte.builtin_packs import ssh_client_rejection as pack_module
from pqlatte.builtin_packs.ssh_client_rejection import SshClientRejectionPack
from pqlatte.client_fo import ClientScan, Probe, Reaction
from pqlatte.engines import ssh_server
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import RunContext, Surface
from pqlatte.vuln import Severity, Vulnerability

KEX = "mlkem768x25519-sha256"


def _scan(control: Reaction, *reactions: Reaction) -> ClientScan:
    level = client_fo.level_of(KEX)
    chosen = client_fo.probes(level, max(len(reactions), 1))
    results = tuple(
        Probe(position=pos, mask=mask, reaction=reaction)
        for (pos, mask), reaction in zip(chosen, reactions, strict=False)
    )
    return ClientScan(group=KEX, level=level, control=control, results=results)


def test_the_pack_describes_itself() -> None:
    info = SshClientRejectionPack.info
    assert info.surfaces == frozenset({Surface.SSH_CLIENT})
    assert SshClientRejectionPack.opt_in
    assert SshClientRejectionPack.default_port == 2222
    assert SshClientRejectionPack.accepts("client:127.0.0.1:2222")
    assert not SshClientRejectionPack.accepts("127.0.0.1:22")


def test_a_client_that_rejects_everything_passes() -> None:
    evidence = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.ABORTED, Reaction.ABORTED))
    assert evidence.outcome is Outcome.PASSED
    assert evidence.kind is EvidenceKind.REJECTION
    assert evidence.engine == "pqlatte-ssh-server"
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


def test_without_a_control_exchange_nothing_is_claimed() -> None:
    evidence = pack_module._evidence(_scan(Reaction.UNCLEAR))
    assert evidence.outcome is Outcome.OBSERVED
    assert evidence.kind is EvidenceKind.ERROR
    assert "not checked" in evidence.summary


def test_the_vulnerability_names_the_key_exchange_and_is_high() -> None:
    failed = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.FINISHED))
    vuln = pack_module._vulnerability("client:127.0.0.1:2222", [failed])
    assert isinstance(vuln, Vulnerability)
    assert vuln.severity is Severity.HIGH
    assert vuln.id == "mlkem-client-rejection"
    assert KEX in vuln.title


def test_digests_name_every_scan() -> None:
    evidence = pack_module._evidence(_scan(Reaction.FINISHED, Reaction.ABORTED))
    assert pack_module.digests([evidence]) == {KEX: "passed control=finished checked=1 accepted=0"}


def test_unknown_peer_profiles_are_refused() -> None:
    ctx = RunContext(target="client:127.0.0.1:2222", peer_profiles=("curve25519-sha256",))
    with pytest.raises(ValueError, match="unknown peer profiles"):
        list(SshClientRejectionPack().run(ctx))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


def _knock(port: int, times: int) -> threading.Thread:
    """A client that only connects, for a run whose exchanges are stubbed."""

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
    monkeypatch: pytest.MonkeyPatch, answers: list[ssh_server.Outcome], probes: int = 2
) -> list[object]:
    calls: list[tuple[int, int] | None] = []

    def fake_handshake(
        conn: socket.socket,
        kex: str,
        probe: tuple[int, int] | None,
        keys: ssh_server.HostKeys | None = None,
    ) -> ssh_server.Outcome:
        calls.append(probe)
        return answers[len(calls) - 1]

    monkeypatch.setattr(ssh_server, "handshake", fake_handshake)
    port = _free_port()
    thread = _knock(port, len(answers))
    ctx = RunContext(target=f"client:127.0.0.1:{port}", peer_profiles=(KEX,), timeout_s=5.0)
    results = list(SshClientRejectionPack(probes=probes).run(ctx))
    thread.join(5)
    return [*results, calls]


def test_a_run_against_a_correct_client_yields_one_passed_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = [
        ssh_server.Outcome(Reaction.FINISHED, "control"),
        ssh_server.Outcome(Reaction.ABORTED, "no"),
        ssh_server.Outcome(Reaction.ABORTED, "no"),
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
        ssh_server.Outcome(Reaction.FINISHED, "control"),
        ssh_server.Outcome(Reaction.ABORTED, "no"),
        ssh_server.Outcome(Reaction.FINISHED, "took it"),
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
    answers = [ssh_server.Outcome(Reaction.NO_PQ_SHARE, "no mlkem kex")]
    *results, calls = _run(monkeypatch, answers)
    assert calls == [None]
    assert isinstance(results[0], Evidence)
    assert results[0].outcome is Outcome.OBSERVED
    assert len(results) == 1


def test_a_handshake_that_breaks_off_is_unclear(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_handshake(*args: object, **kwargs: object) -> ssh_server.Outcome:
        raise ssh_server.ProtocolError("the client sent nonsense")

    monkeypatch.setattr(ssh_server, "handshake", fake_handshake)
    assert pack_module._answer(socket.socket(), KEX, None, ssh_server.HostKeys()) is (
        Reaction.UNCLEAR
    )


def test_a_client_that_never_connects_leaves_the_check_unclear() -> None:
    port = _free_port()
    ctx = RunContext(target=f"client:127.0.0.1:{port}", peer_profiles=(KEX,), timeout_s=0.3)
    results = list(SshClientRejectionPack(probes=1).run(ctx))
    assert len(results) == 1
    evidence = results[0]
    assert isinstance(evidence, Evidence)
    assert evidence.outcome is Outcome.OBSERVED
    assert "not checked" in evidence.summary


def _profiles() -> Iterator[str]:
    yield from SshClientRejectionPack.default_profiles


def test_the_default_profile_is_a_key_exchange_the_server_can_answer() -> None:
    assert set(_profiles()) <= set(ssh_server.algorithms())
