from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pqlatte import pki
from pqlatte.builtin_packs.tls_x509 import PROFILES, TlsX509Pack, chain_of, digests
from pqlatte.engines.openssl import PeerCertificates, parse_certificates
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.limits import RateLimiter
from pqlatte.packs import RunContext, load_packs
from pqlatte.scope import Activity
from pqlatte.vuln import Vulnerability
from tests.fixtures.certs import NOW, issue, pem

FIXTURES = Path(__file__).parent / "fixtures" / "s_client"
EC = ec.generate_private_key(ec.SECP256R1())
CA = issue("ca", EC)
REFUSED = PeerCertificates(False, None, None, (), "handshake_failure", "ssl/tls alert")


def saved(name: str) -> PeerCertificates:
    return parse_certificates((FIXTURES / f"{name}.txt").read_text())


def served(*pems: str) -> PeerCertificates:
    return PeerCertificates(True, "TLSv1.3", "ecdsa_secp256r1_sha256", pems, None, None)


class FakeEngine:
    name = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None

    def __init__(self, **answers: PeerCertificates) -> None:
        self.answers = {PROFILES[p.replace("_", "-")]: a for p, a in answers.items()}

    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates:
        return self.answers.get(sigalgs, REFUSED)


def run(
    engine: FakeEngine, target: str = "a.test", now: Callable[[], datetime] = lambda: NOW
) -> tuple[tuple[Evidence, ...], list[Vulnerability]]:
    ctx = RunContext(target=target, peer_profiles=tuple(PROFILES), limiter=RateLimiter(60_000))
    results = list(TlsX509Pack(lambda: engine, now).run(ctx))
    assert ctx.limiter is not None
    assert ctx.limiter.count == len(PROFILES)
    return (
        tuple(r for r in results if isinstance(r, Evidence)),
        [r for r in results if isinstance(r, Vulnerability)],
    )


def test_each_offer_shows_its_own_certificate() -> None:
    leaf = issue("leaf", EC, CA, san=("a.test",))[0]
    checks, vulns = run(FakeEngine(ecc=served(pem(leaf), pem(CA[0])), ml_dsa=saved("cert_mldsa")))
    assert digests(checks) == {
        "rsa": "refused",
        "ecc": "passed ecdsa_secp256r1_sha256 "
        "[EC secp256r1:ECDSA/SHA-256 < EC secp256r1:ECDSA/SHA-256] weak=none",
        "ml-dsa": "passed mldsa65 [ML-DSA-65:ML-DSA-87 < ML-DSA-87:ML-DSA-87] weak=none",
    }
    assert checks[1].summary.endswith("chain of 2 classical")
    assert "chain of 2 post-quantum; not issued for a.test" in checks[2].summary
    assert vulns == []
    assert pki.pq_summary(chain_of(checks[1]) + chain_of(checks[2])) == "partly post-quantum"


def test_weak_certificate_is_one_vulnerability_per_weakness() -> None:
    checks, vulns = run(FakeEngine(rsa=saved("cert_weak")), "127.0.0.1")
    assert checks[0].outcome is Outcome.FAILED
    assert [v.id for v in vulns] == [
        "x509-weak-key",
        "x509-weak-signature-hash",
        "x509-outside-validity",
    ]
    assert "RSA-1024 key, at least 2048 bits needed" in checks[0].summary
    assert "signature of certificate 0 not checked" in checks[0].summary


def test_saved_refusal_is_a_refusal() -> None:
    seen = saved("cert_refused")
    assert (seen.ok, seen.pems, seen.peer_alert) == (False, (), "handshake_failure")


@pytest.mark.parametrize(
    ("seen", "text"),
    [
        (PeerCertificates(False, None, None, (), None, "Connection refused"), "Connection refused"),
        (PeerCertificates(False, None, None, (), "internal_error", None), "internal_error"),
        (PeerCertificates(False, None, None, (), None, None), "no answer"),
        (served("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"), "malformed"),
    ],
)
def test_no_clear_answer_is_unchecked(seen: PeerCertificates, text: str) -> None:
    checks, vulns = run(FakeEngine(rsa=seen, ecc=seen, ml_dsa=seen))
    assert {c.kind for c in checks} == {EvidenceKind.ERROR}
    assert all(f"not checked ({text}" in c.summary for c in checks)
    assert set(digests(checks).values()) == {"unchecked"}
    assert vulns == []


def test_an_unknown_algorithm_does_not_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pki, "_KEY_OIDS", {})
    checks, _ = run(FakeEngine(ecc=served(pem(CA[0]))))
    assert checks[1].outcome is Outcome.OBSERVED
    assert "not fully recognised" in checks[1].summary
    assert "self-signed" in checks[1].summary


def test_unknown_profile_is_an_error() -> None:
    ctx = RunContext(target="h", peer_profiles=("dsa",))
    with pytest.raises(ValueError, match="unknown peer profiles: dsa"):
        list(TlsX509Pack(FakeEngine).run(ctx))


def test_pack_is_registered_as_discovery() -> None:
    assert load_packs().packs["tls-x509"] is TlsX509Pack
    assert (TlsX509Pack.activity, TlsX509Pack.opt_in) == (Activity.DISCOVERY, False)
