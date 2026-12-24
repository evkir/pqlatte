from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar

import pytest

from pqlatte import pki
from pqlatte.builtin_packs import ssh_negotiation
from pqlatte.claim_checks import RULES, ClaimResult, ClaimsReport, ClaimVerdict, check_claims, judge
from pqlatte.claims import Check, Claim, LoadedClaims, load_claims
from pqlatte.clients import CLIENTS
from pqlatte.engines.openssl import PeerCertificates
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.report import PackRun
from pqlatte.scope import Activity, LoadedScope, Scope, ScopeError
from pqlatte.verdict import Verdict
from tests.fixtures.certs import issue, pem
from tests.test_claims import claim
from tests.test_tls_x509_pack import CA, EC, FakeEngine, saved, served
from tests.test_tls_x509_pack import run as x509_run

CONFIRMED, REFUTED, INCONCLUSIVE, NOT_TESTABLE = ClaimVerdict
PQ, X = "X25519MLKEM768", "X25519"


def ev(kind: EvidenceKind = EvidenceKind.INVENTORY, summary: str = "s", **data: Any) -> Evidence:
    outcome = data.pop("outcome", Outcome.OBSERVED)
    return Evidence(kind=kind, engine="e", summary=summary, outcome=outcome, data=data)


def run_of(*items: Result) -> PackRun:
    return PackRun.from_results("p", "1", "h", items)


def seen(claim_: Claim, *items: Result) -> tuple[ClaimVerdict, str]:
    result = judge(claim_, run_of(*items))
    return result.verdict, result.reason


# --- pq-by-default


def client(name: str, verdict: Verdict, group: str | None = None) -> Finding:
    hs = ev(EvidenceKind.SELECTED_GROUP, ok=group is not None, group=group)
    unclear = verdict is Verdict.INCONCLUSIVE
    return Finding(
        target="h",
        peer_profile=name,
        verdict=verdict,
        evidence=() if unclear else (hs,),
        reason="timeout" if unclear else None,
    )


def clients(**changed: Finding) -> list[Finding]:
    """Every real client gets ML-KEM, except as given; and so does a synthetic one."""
    good = {n: client(n, Verdict.NEGOTIATED, PQ) for n in (*CLIENTS, "classical-first")}
    return list((good | {f.peer_profile: f for f in changed.values()}).values())


def test_by_default_needs_every_real_client() -> None:
    verdict, reason = seen(claim(), *clients())
    assert verdict is CONFIRMED
    assert reason.startswith(f"7 of 7 clients got a post-quantum key exchange ({PQ}: chrome-158, ")


def test_one_classical_client_refutes_even_if_another_is_unclear() -> None:
    bad = client("go-1.26", Verdict.SUPPORTED, X)
    alert = client("go-1.24", Verdict.ABSENT)
    unclear = client("firefox-162", Verdict.INCONCLUSIVE)
    verdict, reason = seen(claim(), *clients(a=bad, b=unclear, c=alert))
    assert verdict is REFUTED
    assert reason.startswith("2 of 7 clients did not get")
    assert "refused: go-1.24" in reason
    assert "X25519: go-1.26" in reason


def test_an_unclear_client_prevents_confirmation() -> None:
    unclear = client("firefox-162", Verdict.INCONCLUSIVE)
    assert seen(claim(), *clients(a=unclear)) == (
        INCONCLUSIVE,
        "not known for firefox-162 (timeout)",
    )
    # A client without any result is not a success either.
    assert seen(claim(), *clients()[1:])[0] is INCONCLUSIVE


def test_offers_that_no_client_sends_count_only_when_named() -> None:
    bad = client("classical-first", Verdict.SUPPORTED, X)
    assert seen(claim(), *clients(a=bad))[0] is CONFIRMED
    assert seen(claim(clients=["classical-first"]), *clients(a=bad))[0] is REFUTED
    assert seen(claim(clients=["chrome-158"]), *clients(a=bad))[0] is CONFIRMED


def test_the_evidence_names_each_client_and_a_shared_probe_once() -> None:
    probe = ev(EvidenceKind.ERROR, "forced probe")
    bad = [client(n, Verdict.ABSENT, X) for n in ("go-1.24", "go-1.26")]
    bad = [f.model_copy(update={"evidence": (*f.evidence, probe)}) for f in bad]
    result = judge(claim(clients=["go-1.24", "go-1.26"]), run_of(*bad))
    assert [e.summary for e in result.evidence] == ["go-1.24: s", "go-1.26: s", "forced probe"]
    assert result.repeat is not None
    assert "--peer go-1.24 --peer go-1.26" in result.repeat


def test_ssh_uses_the_ssh_clients() -> None:
    kex = "mlkem768x25519-sha256"
    found = [client(n, Verdict.NEGOTIATED, kex) for n in ssh_negotiation.PROFILES]
    assert seen(claim(protocol="ssh"), *found)[0] is CONFIRMED
    assert seen(claim(protocol="ssh"), *found[:1])[0] is INCONCLUSIVE


# --- pq-only, accepts, min-version

OLD = ("ssl3", "tls1.0", "tls1.1", "tls1.2")
REFUSED, UNCHECKED = EvidenceKind.INVENTORY, EvidenceKind.ERROR


def inventory(
    groups: tuple[str, ...] = (PQ,),
    complete: bool = True,
    accepted: tuple[str, ...] = ("tls1.3",),
    unchecked: tuple[str, ...] = (),
) -> list[Evidence]:
    out = []
    for v in (*OLD, "tls1.3"):
        if v in accepted:
            out.append(ev(profile=v, ok=True, version=v.upper()))
        else:
            kind = UNCHECKED if v in unchecked else REFUSED
            out.append(ev(kind, f"{v}: no", profile=v, ok=False))
    facts: dict[str, Any] = {"profile": "tls1.3-groups", "ok": bool(groups)}
    if groups:
        facts |= {"groups": list(groups), "complete": complete}
    kind = REFUSED if complete else UNCHECKED
    return [*out, ev(kind, "groups: ...", **facts)]


@pytest.mark.parametrize(
    ("server", "want", "reason"),
    [
        (inventory(), CONFIRMED, f"TLS 1.3 accepts only {PQ}"),
        (inventory(groups=(PQ, X)), REFUTED, "TLS 1.3 accepts X25519"),
        (inventory(groups=(PQ, X), complete=False), REFUTED, "TLS 1.3 accepts X25519"),
        (inventory(accepted=("tls1.2", "tls1.3")), REFUTED, "TLS1.2 is accepted"),
        (inventory(complete=False), INCONCLUSIVE, "groups: ..."),
        (inventory(unchecked=("ssl3",)), INCONCLUSIVE, "ssl3: no"),
        (inventory(groups=(), accepted=()), INCONCLUSIVE, "groups: ..."),
    ],
)
def test_pq_only(server: list[Evidence], want: ClaimVerdict, reason: str) -> None:
    verdict, why = seen(claim(check="pq-only"), *server)
    assert verdict is want
    assert why.startswith(reason)


@pytest.mark.parametrize(
    ("server", "want"),
    [
        (inventory(groups=(PQ, "MLKEM1024")), CONFIRMED),
        (inventory(groups=(PQ, "MLKEM1024"), complete=False), CONFIRMED),
        (inventory(), REFUTED),
        (inventory(complete=False), INCONCLUSIVE),
        # TLS 1.2 alone: it works, and has none of the groups.
        (inventory(groups=(), accepted=("tls1.2",)), REFUTED),
        (inventory(groups=(), accepted=()), INCONCLUSIVE),
        (inventory(groups=(), complete=False), INCONCLUSIVE),
    ],
)
def test_accepts(server: list[Evidence], want: ClaimVerdict) -> None:
    c = claim(check="accepts", algorithms=["mlkem1024", PQ])
    assert seen(c, *server)[0] is want


@pytest.mark.parametrize(
    ("server", "want", "reason"),
    [
        (inventory(accepted=("tls1.2", "tls1.3")), CONFIRMED, "accepted: TLS1.2, TLS1.3;"),
        (inventory(accepted=("tls1.0", "tls1.3")), REFUTED, "accepted: TLS1.0"),
        (inventory(unchecked=("ssl3",)), INCONCLUSIVE, "ssl3: no"),
        (inventory(unchecked=("tls1.2",)), CONFIRMED, "accepted: TLS1.3;"),
        (inventory(accepted=()), INCONCLUSIVE, "no version was accepted"),
    ],
)
def test_min_version(server: list[Evidence], want: ClaimVerdict, reason: str) -> None:
    verdict, why = seen(claim(check="min-version", minimum="tls1.2"), *server)
    assert verdict is want
    assert why.startswith(reason)


@pytest.mark.parametrize(
    ("listed", "only", "accepts"),
    [
        (["mlkem768x25519-sha256"], CONFIRMED, CONFIRMED),
        (["mlkem768x25519-sha256", "curve25519-sha256"], REFUTED, CONFIRMED),
        (["sntrup761x25519-sha512"], CONFIRMED, REFUTED),
        (["mlkem768x25519-sha256", "new@example.org"], INCONCLUSIVE, CONFIRMED),
        ([], INCONCLUSIVE, INCONCLUSIVE),
    ],
)
def test_ssh_lists(listed: list[str], only: ClaimVerdict, accepts: ClaimVerdict) -> None:
    kex = ev(profile="kex", ok=bool(listed), listed=listed)
    assert seen(claim(protocol="ssh", check="pq-only"), kex)[0] is only
    c = claim(protocol="ssh", check="accepts", algorithms=["mlkem768x25519-sha256"])
    assert seen(c, kex)[0] is accepts


# --- pq-certificate


def test_pq_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    leaf = served(pem(issue("leaf", EC, CA)[0]))
    dead = PeerCertificates(False, None, None, (), None, "connection reset")

    def verdict(**answers: PeerCertificates) -> tuple[ClaimVerdict, str]:
        checks, _ = x509_run(FakeEngine(**answers))
        return seen(claim(check="pq-certificate"), *checks)

    assert verdict(ecc=leaf, ml_dsa=saved("cert_mldsa")) == (
        CONFIRMED,
        "a client that offers ML-DSA gets ML-DSA-65, signed ML-DSA-87",
    )
    assert verdict(ecc=leaf)[0] is REFUTED
    assert verdict(ecc=leaf, ml_dsa=leaf) == (
        REFUTED,
        "a client that offers ML-DSA gets EC secp256r1",
    )
    assert verdict()[0] is INCONCLUSIVE  # refuses everyone
    assert verdict(ecc=leaf, ml_dsa=dead)[0] is INCONCLUSIVE
    monkeypatch.setattr(pki, "_KEY_OIDS", {})
    assert verdict(ecc=leaf, ml_dsa=leaf)[0] is INCONCLUSIVE  # a key we cannot name


# --- library-correct


def test_library_correct() -> None:
    c = claim(check="library-correct")
    file = ev(EvidenceKind.LIBRARY, "runs libcrypto")
    good = ev(EvidenceKind.KAT, "all passed", outcome=Outcome.PASSED)
    bad = ev(EvidenceKind.REJECTION, "broken", outcome=Outcome.FAILED)
    lost = ev(EvidenceKind.ERROR, "server library: not checked")
    wire = ev(EvidenceKind.SELECTED_GROUP, ok=True, group=PQ)
    verified = Finding(
        target="h", peer_profile="x", verdict=Verdict.VERIFIED, evidence=(wire, good)
    )
    plain = client("x", Verdict.NEGOTIATED, PQ)
    assert seen(c, verified, file, good) == (CONFIRMED, "runs libcrypto; all passed")
    assert seen(c, plain, file, good, bad) == (REFUTED, "broken")
    assert seen(c, plain, lost)[0] is INCONCLUSIVE
    # The library changed while it was tested: the failure may be of another file.
    assert seen(c, plain, file, bad, lost)[0] is INCONCLUSIVE
    assert seen(c, plain)[0] is INCONCLUSIVE


# --- the result and the report


def test_a_failed_pack_is_inconclusive() -> None:
    result = judge(claim(), PackRun.failed("p", "1", "h", "OSError: no openssl"))
    assert (result.verdict, result.reason) == (
        INCONCLUSIVE,
        "the pack failed: OSError: no openssl",
    )


def test_a_claim_without_a_check_is_not_testable() -> None:
    result = judge(claim(check=None, target=None), None)
    assert result.verdict is NOT_TESTABLE
    assert result.repeat is None


def test_a_result_says_how_to_repeat_it_and_what_it_leaves_out() -> None:
    result = judge(claim(), run_of(*clients()), timeout_s=5)
    assert result.repeat == "pqlatte scan h --scope scope.toml --pack p --timeout 5"
    assert result.limits == RULES[Check.PQ_BY_DEFAULT].limits


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"verdict": CONFIRMED}, "confirmed needs evidence"),
        ({"verdict": REFUTED}, "refuted needs evidence"),
        ({"verdict": NOT_TESTABLE}, "claims without a check"),
        ({"verdict": CONFIRMED, "claim": claim(check=None, target=None)}, "without a check"),
    ],
)
def test_a_result_cannot_claim_more_than_was_seen(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ClaimResult.model_validate({"claim": claim(), "reason": "r", **fields})


class FakeNegotiation(AttackPack):
    info = PackInfo(name="tls", version="1", summary="x", surfaces=frozenset({Surface.TLS}))
    activity = Activity.DISCOVERY
    default_port = 443
    ran: ClassVar[list[str]] = []

    def run(self, ctx: RunContext) -> Iterable[Result]:
        self.ran.append(ctx.target)
        found = clients()
        return [f.model_copy(update={"target": ctx.target}) for f in found]


class FakeInventory(FakeNegotiation):
    info = PackInfo(name="inv", version="1", summary="x", surfaces=frozenset({Surface.TLS}))

    def run(self, ctx: RunContext) -> Iterable[Result]:
        self.ran.append(f"{ctx.target} inv")
        return inventory(groups=(PQ, X))


FILE = """
version = 1
name = "ACME"
claim = [
  { id = "a", says = "Default.", target = "h1", check = "pq-by-default" },
  { id = "b", says = "Only.", target = "h2", check = "pq-only" },
  { id = "c", says = "1.3.", target = "h2", check = "min-version", minimum = "tls1.3" },
  { id = "d", says = "Trained." },
]
"""


@pytest.fixture
def files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[LoadedClaims, LoadedScope]:
    FakeNegotiation.ran.clear()
    for check in Check:
        fake = FakeNegotiation if check is Check.PQ_BY_DEFAULT else FakeInventory
        rule = replace(RULES[check], packs={"tls": fake, "ssh": fake})
        monkeypatch.setitem(RULES, check, rule)
    path = tmp_path / "claims.toml"
    path.write_text(FILE)
    target = [{"host": "h1", "ports": [443]}, {"host": "h2", "ports": [443]}]
    raw = {"version": 1, "name": "t", "target": target, "connections_per_minute": 60_000}
    scope = Scope.model_validate(raw)
    return load_claims(path), LoadedScope(scope=scope, path=tmp_path / "s.toml", sha256="0" * 64)


def test_claims_are_measured_once_and_only_where_asked(
    files: tuple[LoadedClaims, LoadedScope],
) -> None:
    report = check_claims(*files)
    assert FakeNegotiation.ran == ["h1", "h2 inv"]
    assert [r.verdict for r in report.results] == [CONFIRMED, REFUTED, CONFIRMED, NOT_TESTABLE]
    assert report.count(CONFIRMED) == 2
    assert report.claims_sha256 == files[0].sha256
    assert ClaimsReport.model_validate_json(report.to_json()) == report


def test_a_claims_file_authorizes_nothing(files: tuple[LoadedClaims, LoadedScope]) -> None:
    claims, scope = files
    narrow = scope.scope.model_copy(update={"target": scope.scope.target[:1]})
    with pytest.raises(ScopeError, match="h2 is not listed"):
        check_claims(claims, scope.model_copy(update={"scope": narrow}))
    with pytest.raises(ScopeError, match="need a scope file"):
        check_claims(claims, None)
    assert FakeNegotiation.ran == []


def test_untestable_claims_need_no_scope(files: tuple[LoadedClaims, LoadedScope]) -> None:
    claims, _ = files
    alone = claims.file.model_copy(update={"claim": claims.file.claim[-1:]})
    report = check_claims(claims.model_copy(update={"file": alone}), None)
    assert report.scan is None
    assert [r.verdict for r in report.results] == [NOT_TESTABLE]
