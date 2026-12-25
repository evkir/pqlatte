"""The answers for the securagen lab say what the connections showed, and no more."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pqlatte.builtin_packs.tls_inventory import TlsInventoryPack
from pqlatte.builtin_packs.tls_negotiation import TlsPqNegotiationPack
from pqlatte.engines.openssl import Handshake, Selection
from pqlatte.packs import AttackPack, RunContext
from pqlatte.report import PackRun, Report
from pqlatte.tls import Offer, canonical
from pqlatte.tls_suites import TLS13_SUITES, Suite, Version

LAB = Path(__file__).parents[1] / "examples" / "securagen-lab"
sys.path.insert(0, str(LAB))

import answers  # noqa: E402 - an example, not a package
from securagen_clients import SecuragenClientsPack  # noqa: E402

HOST = "kx99.lab.test:443"
HYBRID, PURE = "X25519MLKEM768", "MLKEM1024"


class Server:
    """Takes the client's key share if it can, or insists on its own first choice."""

    name = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None

    def __init__(self, *groups: str, strict: bool = False, alert: str | None = None) -> None:
        self.groups = groups
        self.strict = strict
        self.alert = alert or "handshake_failure"

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        common = [g for g in self.groups if g in offer.groups]
        if not common:
            return Handshake(False, None, False, self.alert, "")
        shared = [g for g in common if g in offer.key_shares]
        group = shared[0] if shared and not self.strict else common[0]
        assert canonical(group) == group
        return Handshake(True, group, group not in offer.key_shares, None, "")

    def suites(self, version: Version) -> tuple[Suite, ...]:
        return TLS13_SUITES[:1]

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection:
        wanted = Version.TLS1_3 if self.groups else Version.TLS1_2
        if version is wanted and suites:
            return Selection(version, suites[0].id, None, None)
        return Selection(None, None, "protocol_version", None)


def scan(server: Server, *packs: type[AttackPack]) -> list[PackRun]:
    runs = []
    for cls in packs or (TlsInventoryPack, SecuragenClientsPack):
        ctx = RunContext(target=HOST, peer_profiles=cls.default_profiles)
        results = cls(lambda: server).run(ctx)  # type: ignore[call-arg]
        runs.append(PackRun.from_results(cls.info.name, "1", HOST, results))
    return runs


def ask(server: Server) -> dict[str, str]:
    return {q: a["answer"] for q, a in answers.answers(scan(server)).items()}


def test_a_server_with_both_kinds() -> None:
    got = ask(Server(HYBRID, PURE, "X25519"))
    assert got == {
        "x25519mlkem768_supported": "yes",
        "secp256r1mlkem768_supported": "no",
        "secp384r1mlkem1024_supported": "no",
        "mlkem768_supported": "no",
        "mlkem1024_supported": "yes",
        "any_hybrid_supported": "yes",
        "any_pq_pure_supported": "yes",
        "tls12_handshake_succeeds": "no",
        "tls13_handshake_succeeds": "yes",
        "browser_like_outcome": "hybrid",
        "classical_forced_by_hrr": "no",
        "retry_behaviour": "accepts_classical_share",
    }


@pytest.mark.parametrize(
    ("server", "outcome", "forced", "retry"),
    [
        (Server(HYBRID, "X25519", strict=True), "hybrid", "no", "retries_to_hybrid"),
        (Server("X25519"), "classical", "no", "not_applicable"),
        (Server("secp256r1", strict=True), "classical", "yes", "not_applicable"),
        (Server("secp384r1"), "fail", "not_applicable", "not_applicable"),
        (Server(alert="protocol_version"), "fail", "not_applicable", "not_applicable"),
    ],
)
def test_client_questions(server: Server, outcome: str, forced: str, retry: str) -> None:
    got = ask(server)
    keys = ("browser_like_outcome", "classical_forced_by_hrr", "retry_behaviour")
    assert tuple(got[k] for k in keys) == (outcome, forced, retry)


def test_a_server_without_tls13_has_no_group() -> None:
    got = ask(Server(alert="protocol_version"))
    assert (got["any_hybrid_supported"], got["any_pq_pure_supported"]) == ("no", "no")
    assert (got["tls12_handshake_succeeds"], got["tls13_handshake_succeeds"]) == ("yes", "no")


def test_silence_is_unknown() -> None:
    silent = Server(alert="internal_error")
    got = ask(silent)
    assert {got[q] for q in (*answers.HYBRID, *answers.PURE)} == {"unknown"}
    assert got["any_hybrid_supported"] == "unknown"
    assert got["browser_like_outcome"] == "unknown"


def test_similar_built_in_clients_are_marked() -> None:
    got = answers.answers(scan(Server(HYBRID, "X25519"), TlsPqNegotiationPack))
    assert got["browser_like_outcome"] == {"answer": "hybrid", "kind": "derived"}
    assert got["mlkem768_supported"] == {"answer": "unknown"}


def test_a_contradiction_is_an_error() -> None:
    runs = [*scan(Server("X25519")), *scan(Server(HYBRID), SecuragenClientsPack)]
    with pytest.raises(ValueError, match="contradicts itself about X25519MLKEM768"):
        answers.answers(runs)


@pytest.mark.parametrize(
    ("host", "endpoint"),
    [
        ("kx01", "KX-01"),
        ("kx03a", "KX-03a"),
        ("kx02t13", "KX-02-t13"),
        ("rt03f", "RT-03-fixed"),
        ("cal04", "CAL-04"),
    ],
)
def test_endpoint_ids(host: str, endpoint: str) -> None:
    assert answers.endpoint(f"{host}.lab.test:443") == endpoint


def test_main_prints_the_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = Report(started_at=datetime.now(UTC), runs=tuple(scan(Server(HYBRID))))
    path = tmp_path / "report.json"
    path.write_text(report.model_dump_json())
    monkeypatch.setattr(sys, "argv", ["answers.py", str(path)])
    answers.main()
    doc = json.loads(capsys.readouterr().out)
    assert doc["tool"]["name"] == "pqlatte"
    assert len(doc["answers"]) == 12
    assert {a["endpoint"] for a in doc["answers"]} == {"KX-99"}
