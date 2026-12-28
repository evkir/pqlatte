from dataclasses import dataclass, field
from pathlib import Path

import pytest

from pqlatte.builtin_packs.tls_inventory import GROUPS, TlsInventoryPack, digests, suites_of
from pqlatte.engines.openssl import Handshake, Selection
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.limits import RateLimiter
from pqlatte.packs import RunContext, load_packs
from pqlatte.report import PackRun
from pqlatte.scope import Activity
from pqlatte.tls import GROUPS as ALL_GROUPS
from pqlatte.tls import Offer
from pqlatte.tls_suites import TLS13_SUITES, Suite, Version, parse_suites
from pqlatte.vuln import Severity, Vulnerability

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
    groups: tuple[str, ...] = ()
    group_end: str | None = "handshake_failure"
    group_closed: bool = False
    gone_after: int = 1_000  # connections
    name: str = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None
    hellos: list[int] = field(default_factory=list)

    def suites(self, version: Version) -> tuple[Suite, ...]:
        if version in self.unsupported:
            return ()
        return TLS13_SUITES if version is Version.TLS1_3 else self.listed

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection:
        self.hellos.append(len(suites))
        if len(self.hellos) > self.gone_after:
            return CLOSED
        if version not in self.accepts:
            return self.otherwise
        offered = {s.name: s.id for s in suites}
        chosen = next((n for n in self.accepts[version] if n in offered), None)
        return self.end if chosen is None else Selection(version, offered[chosen], None, None)

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        self.hellos.append(len(offer.groups))
        group = next((g for g in self.groups if g in offer.groups), None)
        if group is None and self.group_closed:
            return Handshake(False, None, False, None, "", closed=True)
        if group is None:
            return Handshake(False, None, False, self.group_end, "")
        # As s_client prints it.
        return Handshake(True, "prime256v1" if group == "secp256r1" else group, False, None, "")


def run(
    server: Server, *profiles: str, target: str = "h"
) -> tuple[dict[str, Evidence], dict[str, Vulnerability]]:
    ctx = RunContext(
        target=target, peer_profiles=profiles or tuple(Version), limiter=RateLimiter(60_000)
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


@pytest.mark.parametrize(
    ("target", "severity"),
    [
        ("h", Severity.HIGH),
        ("imap://h", Severity.HIGH),
        ("smtp://h:587", Severity.HIGH),  # mail programs check the certificate
        ("smtp://h", Severity.LOW),  # other mail servers do not
    ],
)
def test_anonymous_suites_matter_less_between_mail_servers(target: str, severity: Severity) -> None:
    server = Server({Version.TLS1_2: [s.name for s in LISTED]})
    _, vulns = run(server, "tls1.2", target=target)
    assert vulns["tls-anonymous"].severity is severity
    assert vulns["tls-no-encryption"].severity is Severity.HIGH
    assert server.starttls == (target.partition("://")[0] if "://" in target else None)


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


def test_suites_that_openssl_never_offers_are_named() -> None:
    server = Server({Version.TLS1_2: [GOOD.name], Version.TLS1_3: [TLS13_SUITES[0].name]})
    checks, _ = run(server, "tls1.2", "tls1.3")
    assert "never checked: static ECDH" in checks["tls1.2"].summary
    assert "never checked" not in checks["tls1.3"].summary


def test_every_group_is_found_in_the_servers_order() -> None:
    server = Server({}, groups=("secp256r1", "MLKEM1024", "X25519MLKEM768", "ffdhe2048"))
    checks, vulns = run(server, GROUPS)
    n = len(ALL_GROUPS)
    assert server.hellos == [n, n - 1, n - 2, n - 3, n - 4]
    ev = checks[GROUPS]
    assert ev.data["groups"] == list(server.groups)
    assert ev.outcome is Outcome.PASSED
    assert ev.summary == (
        "TLS 1.3 groups: post-quantum MLKEM1024, X25519MLKEM768; classical secp256r1, ffdhe2048"
    )
    assert digests((ev,)) == {GROUPS: "groups MLKEM1024 X25519MLKEM768 ffdhe2048 secp256r1"}
    assert vulns == {}


def test_a_server_that_takes_every_group_ends_the_list() -> None:
    checks, _ = run(Server({}, groups=ALL_GROUPS), GROUPS)
    assert checks[GROUPS].outcome is Outcome.PASSED
    assert checks[GROUPS].data["complete"] is True


@pytest.mark.parametrize(
    ("groups", "end", "kind", "outcome", "summary"),
    [
        (("X25519",), None, "inventory", "observed", "none; classical X25519; list cut short (no"),
        ((), "protocol_version", "inventory", "observed", "groups: refused (protocol_version)"),
        ((), None, "error", "observed", "groups: not checked (no answer)"),
    ],
)
def test_a_group_list_says_how_it_ended(
    groups: tuple[str, ...], end: str | None, kind: str, outcome: str, summary: str
) -> None:
    checks, _ = run(Server({}, groups=groups, group_end=end), GROUPS)
    ev = checks[GROUPS]
    assert (ev.kind.value, ev.outcome.value) == (kind, outcome)
    assert summary in ev.summary


def test_java_ends_its_group_list_with_another_alert() -> None:
    server = Server({}, groups=("X25519", "secp256r1"), group_end="unexpected_message")
    checks, _ = run(server, GROUPS)
    assert checks[GROUPS].outcome is Outcome.PASSED
    assert "cut short" not in checks[GROUPS].summary


CLOSED = Selection(None, None, None, "unexpected eof while reading")


def test_a_server_that_refuses_by_hanging_up() -> None:
    # lighttpd with GnuTLS sends no alert.
    server = Server(
        {Version.TLS1_3: [TLS13_SUITES[0].name]},
        end=CLOSED,
        otherwise=CLOSED,
        groups=("X25519",),
        group_closed=True,
    )
    checks, _ = run(server, "tls1.0", "tls1.2", "tls1.3", GROUPS)
    assert checks["tls1.0"].outcome is Outcome.PASSED
    assert checks["tls1.2"].summary == "TLS 1.2: refused (closed twice without an alert)"
    assert checks["tls1.3"].data["complete"] is True
    assert checks[GROUPS].data["complete"] is True
    # Four lists of 1, 1, 2 and 2 connections, and for each one more try and one control.
    assert len(server.hellos) == 6 + 8


def test_a_server_that_takes_only_groups_is_a_control_too() -> None:
    server = Server({}, otherwise=CLOSED, groups=("X25519",))
    checks, _ = run(server, "tls1.0", GROUPS)
    assert checks["tls1.0"].kind is EvidenceKind.INVENTORY


def test_hanging_up_on_everything_is_not_a_refusal() -> None:
    checks, _ = run(Server({}, otherwise=CLOSED, group_closed=True), "tls1.2", GROUPS)
    assert {c.kind for c in checks.values()} == {EvidenceKind.ERROR}


def test_a_server_that_has_gone_away_meanwhile_refused_nothing() -> None:
    server = Server({Version.TLS1_2: [GOOD.name]}, end=CLOSED, gone_after=2)
    checks, _ = run(server, "tls1.2")
    assert "list cut short (unexpected eof while reading)" in checks["tls1.2"].summary
    assert len(server.hellos) == 4


def test_unknown_profile_is_an_error() -> None:
    with pytest.raises(ValueError, match=r"unknown peer profiles: tls2 \(use ssl3"):
        run(Server({}), "tls2")


def test_pack_is_registered_as_discovery() -> None:
    cls = load_packs().packs["tls-inventory"]
    assert cls is TlsInventoryPack
    assert (cls.activity, cls.opt_in, cls.default_port) == (Activity.DISCOVERY, False, 443)
