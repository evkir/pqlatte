"""The files under examples/ work as their documentation says."""

import os
import sys
import tomllib
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest
from packaging.requirements import Requirement

from pqlatte import __version__
from pqlatte.engines.openssl import Handshake
from pqlatte.packs import AttackPack, Registry, RunContext, load_packs
from pqlatte.report import PackRun
from pqlatte.scan import run_pack
from pqlatte.tls import Offer

EXAMPLES = Path(__file__).parents[1] / "examples"
HARNESS = f"{sys.executable} {EXAMPLES / 'harness' / 'pyca_harness.py'}"

PACK = "example-own-clients"

needs_lab = pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")


def outcomes(run: PackRun) -> dict[str, str]:
    assert run.error is None
    return {str(c.data["level"]): c.outcome.value for c in run.checks}


def test_kem_harness_passes_what_the_library_has() -> None:
    pack = load_packs().packs["mlkem-wycheproof"]
    run = run_pack(pack, f"harness:{HARNESS} kem", None, 20)
    assert outcomes(run) == {"512": "observed", "768": "passed", "1024": "passed"}
    assert not run.vulnerabilities


def test_kem_harness_cannot_encapsulate_so_rejection_is_not_checked() -> None:
    pack = load_packs().packs["mlkem-implicit-rejection"]
    run = run_pack(pack, f"harness:{HARNESS} kem", ["768"], 20)
    assert run.checks_state == "unchecked"


def test_signature_harness_verifies_but_does_not_sign() -> None:
    pack = load_packs().packs["mldsa-wycheproof"]
    run = run_pack(pack, f"sig-harness:{HARNESS} sig", None, 20)
    assert outcomes(run) == {"44": "passed", "65": "passed", "87": "passed"}
    assert all("signing not checked" in c.summary for c in run.checks)


def test_signature_harness_has_no_slh_dsa() -> None:
    pack = load_packs().packs["slhdsa-checks"]
    run = run_pack(pack, f"sig-harness:{HARNESS} sig", ["SHA2-128f"], 20)
    assert run.checks_state == "unchecked"


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch) -> Registry:
    """The example pack, found through its pyproject.toml as if it were installed."""
    monkeypatch.syspath_prepend(str(EXAMPLES / "custom-pack"))
    project = tomllib.loads((EXAMPLES / "custom-pack" / "pyproject.toml").read_text())["project"]
    return load_packs(
        EntryPoint(name=name, value=value, group=group)
        for group, points in project["entry-points"].items()
        for name, value in points.items()
    )


class FakeServer:
    """Picks the first group it knows among the key shares, then among the groups."""

    name = "fake-tls"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None

    def __init__(self, *groups: str, alert: str = "handshake_failure") -> None:
        self.groups = groups
        self.alert = alert

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        for i, offered in enumerate((offer.key_shares, offer.groups)):
            for group in offered:
                if group in self.groups:
                    return Handshake(True, group, bool(i), None, "")
        return Handshake(False, None, False, self.alert, "")


def verdicts(installed: Registry, server: FakeServer) -> dict[str, str]:
    cls: Any = installed.packs[PACK]
    pack: AttackPack = cls(lambda: server)
    ctx = RunContext(target="h", peer_profiles=cls.default_profiles)
    run = PackRun.from_results(PACK, "0", "h", pack.run(ctx))
    assert run.verdict is not None
    return {peer: v.value for peer, v in run.verdict.per_peer.items()}


def test_example_pack_loads(installed: Registry) -> None:
    assert installed.errors == {}
    assert list(installed.packs) == [PACK]


@pytest.mark.parametrize(
    ("server", "terminal", "agent"),
    [
        (FakeServer("SecP256r1MLKEM768", "X25519MLKEM768"), "negotiated", "negotiated"),
        (FakeServer("X25519MLKEM768", "secp256r1"), "supported", "negotiated"),
        (FakeServer("secp256r1", "X25519"), "absent", "absent"),
        # Java without ML-KEM.
        (FakeServer("secp256r1", "X25519", alert="unexpected_message"), "absent", "absent"),
        (FakeServer("secp256r1", "X25519", alert="internal_error"), "inconclusive", "inconclusive"),
    ],
)
def test_example_pack_verdicts(
    installed: Registry, server: FakeServer, terminal: str, agent: str
) -> None:
    assert verdicts(installed, server) == {"terminal": terminal, "agent": agent}


def test_example_pack_refuses_an_unknown_client(installed: Registry) -> None:
    run = run_pack(installed.packs[PACK], "h", ["nobody"], 1)
    assert run.error is not None
    assert "unknown peer profiles: nobody" in run.error


@pytest.mark.lab
@needs_lab
def test_example_pack_on_the_lab(installed: Registry) -> None:
    # tls-pq-nist-flat: accepts the terminal's P-256 key share although it has the hybrid.
    run = run_pack(installed.packs[PACK], "127.0.0.1:14437", None, 10)
    assert run.error is None
    assert run.verdict is not None
    assert {p: v.value for p, v in run.verdict.per_peer.items()} == {
        "terminal": "supported",
        "agent": "supported",
    }


@pytest.mark.parametrize("folder", ["custom-pack", "securagen-lab"])
def test_example_packs_take_this_version_and_not_every_later_one(folder: str) -> None:
    project = tomllib.loads((EXAMPLES / folder / "pyproject.toml").read_text())["project"]
    (needed,) = map(Requirement, project["dependencies"])
    assert needed.name == "pqlatte"
    assert needed.specifier.contains(__version__, prereleases=True)
    assert not needed.specifier.contains("2.0.0")
