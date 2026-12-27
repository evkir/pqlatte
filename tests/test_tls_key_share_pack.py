from dataclasses import dataclass, field

import pytest

from pqlatte import keyshare
from pqlatte.builtin_packs.tls_key_share import TlsKeyShareChecksPack, digests
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.limits import RateLimiter
from pqlatte.packs import Result, RunContext, load_packs
from pqlatte.vuln import Severity, Vulnerability

X, P256, P384 = keyshare.GROUPS
ACCEPTED = "AssertionError: Unexpected message from peer: Handshake(server_hello)"
DOWN = "ConnectionRefusedError: [Errno 111] Connection refused"


@dataclass
class FakeEngine:
    """Every probe is refused correctly unless ``errors`` says otherwise."""

    errors: dict[str, str] = field(default_factory=dict)
    dies: bool = False
    name: str = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None
    calls: list[list[str]] = field(default_factory=list)

    def run(
        self, host: str, port: int, probes: list[str], timeout_s: float
    ) -> dict[str, str | None]:
        self.calls.append(probes)
        if self.dies and len(self.calls) > 2:
            return dict.fromkeys(probes, DOWN)
        return {p: self.errors.get(p) for p in probes}


def run(engine: FakeEngine, *groups: str) -> list[Result]:
    ctx = RunContext(target="h:8443", peer_profiles=groups or tuple(keyshare.GROUPS))
    return list(TlsKeyShareChecksPack(lambda: engine).run(ctx))


def split(results: list[Result]) -> tuple[list[Evidence], list[Vulnerability]]:
    return (
        [r for r in results if isinstance(r, Evidence)],
        [r for r in results if isinstance(r, Vulnerability)],
    )


def test_a_strict_server_passes_between_two_controls() -> None:
    engine = FakeEngine()
    checks, vulns = split(run(engine))
    assert [c.outcome for c in checks] == [Outcome.PASSED] * 3
    assert vulns == []
    controls = [keyshare.control_name(g) for g in keyshare.GROUPS]
    assert engine.calls[0] == engine.calls[2] == controls
    assert len(engine.calls[1]) == 7 + 10 + 10


def test_a_rate_limit_means_one_probe_per_start() -> None:
    engine, limiter = FakeEngine(), RateLimiter(60_000)
    ctx = RunContext(target="h", peer_profiles=(X,), limiter=limiter)
    checks, _ = split(list(TlsKeyShareChecksPack(lambda: engine).run(ctx)))
    assert [c.outcome for c in checks] == [Outcome.PASSED]
    assert all(len(c) == 1 for c in engine.calls)
    assert limiter.count == len(engine.calls) == 1 + 7 + 1


def test_used_keys_are_one_vulnerability_per_missing_check() -> None:
    engine = FakeEngine(
        {
            "x25519mlkem768: malformed pqc part, variable 0": ACCEPTED,
            "secp256r1mlkem768: malformed pqc part, variable 1": ACCEPTED,
            "secp256r1mlkem768: malformed classical part": ACCEPTED,
            "secp384r1mlkem1024: padded key share": ACCEPTED,
        }
    )
    checks, vulns = split(run(engine))
    assert [c.outcome for c in checks] == [Outcome.FAILED] * 3
    assert checks[1].summary == "SecP256r1MLKEM768: 2 of 10 invalid shares used (1 pq, 1 classical)"
    assert [(v.id, v.severity, len(v.evidence)) for v in vulns] == [
        ("tls-classical-share-unchecked", Severity.MEDIUM, 1),
        ("tls-mlkem-key-unchecked", Severity.LOW, 2),
        ("tls-key-share-length-unchecked", Severity.LOW, 1),
    ]


def test_group_without_a_working_handshake_is_never_probed() -> None:
    engine = FakeEngine({keyshare.control_name(X): DOWN, keyshare.control_name(P384): DOWN})
    checks, vulns = split(run(engine))
    assert digests(tuple(checks)) == {
        X: "unchecked",
        P384: "unchecked",
        P256: "rejected=10 missing=none",
    }
    assert all(p.startswith("secp256r1") for call in engine.calls[1:] for p in call)
    assert vulns == []


def test_unreachable_server_gets_only_the_control() -> None:
    engine = FakeEngine({keyshare.control_name(X): DOWN})
    checks, _ = split(run(engine, X))
    assert len(engine.calls) == 1
    assert checks[0].kind is EvidenceKind.ERROR
    assert "Connection refused" in checks[0].summary


def test_server_that_stops_working_is_not_a_pass() -> None:
    checks, vulns = split(run(FakeEngine(dies=True), X))
    assert checks[0].outcome is Outcome.OBSERVED
    assert "normal handshake failed after the probes" in checks[0].summary
    assert vulns == []


def test_unclear_answer_is_not_a_pass() -> None:
    engine = FakeEngine({"x25519mlkem768: truncated key share": "AssertionError: Timeout"})
    checks, _ = split(run(engine, X))
    assert checks[0].outcome is Outcome.OBSERVED
    assert "1 probes without a clear answer" in checks[0].summary


def test_unknown_group_is_an_error() -> None:
    with pytest.raises(ValueError, match="unknown peer profiles: MLKEM768"):
        run(FakeEngine(), "MLKEM768")


def test_pack_is_registered_and_opt_in() -> None:
    packs = load_packs().packs
    assert packs["tls-key-share-checks"] is TlsKeyShareChecksPack
    opt_in = [n for n, c in packs.items() if c.opt_in]
    assert opt_in == [
        "ssh-client-rejection",
        "tls-client-rejection",
        "tls-key-share-checks",
        "tls-server-library",
    ]
