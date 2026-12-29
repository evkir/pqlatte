"""Packs written for older versions give the same results with the code of today."""

import hashlib
import sys
import tomllib
from collections.abc import Callable
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest

from pqlatte.engines.openssl import Handshake, TlsEngine
from pqlatte.packs import AttackPack, Registry, load_packs
from pqlatte.report import PackRun
from pqlatte.scan import run_pack
from pqlatte.tls import Offer
from pqlatte.verdict import Verdict

FOLDER = Path(__file__).parent / "fixtures" / "frozen_packs"
VERSIONS = sorted(p.name for p in FOLDER.iterdir() if p.is_dir() and p.name.startswith("v"))
HYBRID = "X25519MLKEM768"


def load(version: str, monkeypatch: pytest.MonkeyPatch) -> Registry:
    """The packs of a folder, found as if they were installed."""
    monkeypatch.syspath_prepend(str(FOLDER / version))
    # The example pack of today has the same module name, and other tests use it.
    today = sys.modules.pop("own_clients", None)
    project = tomllib.loads((FOLDER / version / "pyproject.toml").read_text())["project"]
    points = project["entry-points"]["pqlatte.packs"]
    found = load_packs(EntryPoint(n, v, "pqlatte.packs") for n, v in points.items())
    sys.modules.pop("own_clients", None)
    if today is not None:
        sys.modules["own_clients"] = today
    return found


class Server:
    name = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None

    def __init__(self, *groups: str) -> None:
        self.groups = groups

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        for late, offered in enumerate((offer.key_shares, offer.groups)):
            for group in offered:
                if group in self.groups:
                    return Handshake(True, group, bool(late), None, "")
        return Handshake(False, None, False, "handshake_failure", "")


def with_engine(pack: type[AttackPack], make: Callable[[], TlsEngine]) -> type[AttackPack]:
    """The pack with a fake engine, passed the way its constructor takes one."""
    anything: Any = pack

    class Faked(anything):  # type: ignore[misc]
        def __init__(self) -> None:
            super().__init__(make)

    return Faked


def verdicts(run: PackRun) -> dict[str, str]:
    assert run.error is None
    assert run.verdict is not None
    return {peer: v.value for peer, v in run.verdict.per_peer.items()}


@pytest.mark.parametrize("version", VERSIONS)
def test_old_packs_load(version: str, monkeypatch: pytest.MonkeyPatch) -> None:
    found = load(version, monkeypatch)
    assert found.errors == {}
    assert found.packs


def test_the_pack_of_0_1_0_is_the_released_one() -> None:
    text = (FOLDER / "v0_1_0" / "own_clients.py").read_bytes()
    assert hashlib.sha256(text).hexdigest() == (
        "139dd23348dda41bee4afd11449b45fffca02d693f776d6652a1da1bd5c2ff27"
    )


@pytest.mark.parametrize(
    ("groups", "terminal", "agent"),
    [
        (("SecP256r1MLKEM768", HYBRID), "negotiated", "negotiated"),
        ((HYBRID, "secp256r1"), "supported", "negotiated"),
        (("secp256r1", "X25519"), "absent", "absent"),
        ((), "inconclusive", "inconclusive"),
    ],
)
def test_example_pack_of_0_1_0(
    groups: tuple[str, ...], terminal: str, agent: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = load("v0_1_0", monkeypatch).packs["example-own-clients"]
    run = run_pack(with_engine(pack, lambda: Server(*groups)), "h", None, 1)
    assert verdicts(run) == {"terminal": terminal, "agent": agent}


@pytest.mark.parametrize(
    ("groups", "eager", "late"),
    [
        ((HYBRID,), "negotiated", "negotiated"),
        ((HYBRID, "X25519"), "negotiated", "supported"),
        (("X25519",), "absent", "absent"),
    ],
)
def test_server_pack(
    groups: tuple[str, ...], eager: str, late: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = load("v0_9_0", monkeypatch).packs["frozen-server"]
    assert pack.accepts("smtp://h")
    run = run_pack(with_engine(pack, lambda: Server(*groups)), "smtp://h", None, 1)
    assert verdicts(run) == {"eager": eager, "late": late}


def test_library_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    pack = load("v0_9_0", monkeypatch).packs["frozen-library"]
    assert pack.accepts("harness:prog kem")
    run = run_pack(pack, "harness:prog kem", None, 1)
    assert run.error is None
    assert [(c.engine, c.summary, c.outcome.value) for c in run.checks] == [
        ("prog", "good", "passed"),
        ("prog", "bad", "failed"),
        ("prog", "unknown", "observed"),
    ]
    assert [v.id for v in run.vulnerabilities] == ["frozen-bug"]


def test_client_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    pack = load("v0_9_0", monkeypatch).packs["frozen-client"]
    assert pack.accepts("client:127.0.0.1")
    run = run_pack(pack, "client:127.0.0.1", None, 1)
    assert verdicts(run) == {v.value: v.value for v in Verdict}
    assert run.findings[0].evidence[0].summary == "127.0.0.1 port 4433"
