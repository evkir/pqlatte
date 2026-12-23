from dataclasses import dataclass, field
from pathlib import Path

import pytest

from pqlatte.builtin_packs.tls_inventory import TlsInventoryPack, digests, suites_of
from pqlatte.engines.openssl import Selection
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.limits import RateLimiter
from pqlatte.packs import RunContext, load_packs
from pqlatte.report import PackRun
from pqlatte.scope import Activity
from pqlatte.tls_suites import TLS13_SUITES, Suite, Version, parse_suites
from pqlatte.vuln import Vulnerability

LISTED = parse_suites((Path(__file__).parent / "fixtures/openssl_ciphers.txt").read_text())
GOOD, *_ = LISTED
REFUSED = Selection(None, None, "protocol_version", None)
NO_SUITE = Selection(None, None, "handshake_failure", None)
SILENT = Selection(None, None, None, "timed out")


@dataclass
class Server:
    """Accepts the named suites per version, in its own order."""

    accepts: dict[Version, list[str]]
    end: Selection = NO_SUITE
    otherwise: Selection = REFUSED
    listed: tuple[Suite, ...] = LISTED
    unsupported: tuple[Version, ...] = ()
    name: str = "fake"
    addresses: tuple[str, ...] = ()
    hellos: list[int] = field(default_factory=list)

    def suites(self, version: Version) -> tuple[Suite, ...]:
        if version in self.unsupported:
            return ()
        return TLS13_SUITES if version is Version.TLS1_3 else self.listed

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection:
        self.hellos.append(len(suites))
        if version not in self.accepts:
            return self.otherwise
        offered = {s.name: s.id for s in suites}
        chosen = next((n for n in self.accepts[version] if n in offered), None)
        return self.end if chosen is None else Selection(version, offered[chosen], None, None)


def run(server: Server, *profiles: str) -> tuple[dict[str, Evidence], dict[str, Vulnerability]]:
    ctx = RunContext(
        target="h", peer_profiles=profiles or tuple(Version), limiter=RateLimiter(60_000)
    )
    results = list(TlsInventoryPack(lambda: server).run(ctx))
    assert ctx.limiter is not None
    assert ctx.limiter.count == len(server.hellos)
    checks = {str(r.data["profile"]): r for r in results if isinstance(r, Evidence)}
    return checks, {r.id: r for r in results if isinstance(r, Vulnerability)}


def test_modern_server_passes() -> None:
    server = Server({Version.TLS1_2: [GOOD.name], Version.TLS1_3: [TLS13_SUITES[1].name]})
    checks, vulns = run(server)
    assert vulns == {}
    assert digests(tuple(checks.values())) == {
        "ssl3": "refused",
        "tls1.0": "refused",
        "tls1.1": "refused",
        "tls1.2": f"passed {GOOD.name}",
        "tls1.3": "passed TLS_CHACHA20_POLY1305_SHA256",
    }
    assert {c.outcome for c in checks.values()} == {Outcome.PASSED}
    assert "no post-quantum key exchange exists" in checks["tls1.2"].summary


def test_every_suite_is_found_in_the_servers_order() -> None:
    names = [s.name for s in reversed(LISTED)]
    server = Server({Version.TLS1_2: names})
    checks, vulns = run(server, "tls1.2")
    assert [s.name for s in suites_of(checks["tls1.2"])] == names
    assert server.hellos == [5, 4, 3, 2, 1]
    assert set(vulns) == {"tls-no-encryption", "tls-anonymous", "tls-weak-cipher"}
    assert "RSA key transport has no forward secrecy" in checks["tls1.2"].summary


def test_a_deprecated_version_is_a_vulnerability_with_any_suite() -> None:
    checks, vulns = run(Server({Version.TLS1_0: [GOOD.name], Version.SSL3: [GOOD.name]}))
    (vuln,) = vulns.values()
    assert vuln.id == "tls-deprecated-version"
    assert [e.data["profile"] for e in vuln.evidence] == ["ssl3", "tls1.0"]
    assert checks["tls1.1"].outcome is Outcome.PASSED


def test_a_list_cut_short_does_not_pass() -> None:
    checks, _ = run(Server({Version.TLS1_2: [GOOD.name]}, end=SILENT), "tls1.2")
    assert checks["tls1.2"].outcome is Outcome.OBSERVED
    assert "list cut short (timed out)" in checks["tls1.2"].summary


def test_silence_is_not_a_refusal() -> None:
    checks, vulns = run(Server({}, otherwise=SILENT))
    assert {c.kind for c in checks.values()} == {EvidenceKind.ERROR}
    assert vulns == {}
    run_ = PackRun.from_results("p", "1", "h", checks.values())
    assert run_.unassessed


def test_a_lower_version_in_the_answer_is_a_refusal() -> None:
    lower = Selection(Version.TLS1_0, GOOD.id, None, None)
    checks, _ = run(Server({}, otherwise=lower), "tls1.2")
    assert checks["tls1.2"].summary == "TLS 1.2: refused (answered with TLS 1.0)"


def test_what_the_client_cannot_offer_is_said() -> None:
    server = Server({Version.TLS1_2: [GOOD.name]}, listed=(GOOD,), unsupported=(Version.SSL3,))
    checks, _ = run(server, "ssl3", "tls1.2")
    assert checks["ssl3"].kind is EvidenceKind.ERROR
    assert "cannot offer RC4, 3DES" in checks["tls1.2"].summary


def test_unknown_profile_is_an_error() -> None:
    with pytest.raises(ValueError, match=r"unknown peer profiles: tls2 \(use ssl3"):
        run(Server({}), "tls2")


def test_pack_is_registered_as_discovery() -> None:
    cls = load_packs().packs["tls-inventory"]
    assert cls is TlsInventoryPack
    assert (cls.activity, cls.opt_in, cls.default_port) == (Activity.DISCOVERY, False, 443)
