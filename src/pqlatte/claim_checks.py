"""Verdicts on claims, from what the packs saw.

Nothing here connects to a target. Each check names the packs that measure what
it needs, and a rule reads their evidence. The rules are one-sided on purpose:

confirmed      everything the claim says was seen, nothing was left unclear
refuted        a counterexample was seen; "no answer" is never one
inconclusive   neither, with the reason
not-testable   the claim names no check
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.config import JsonDict

from pqlatte import __version__, classical
from pqlatte.builtin_packs import (
    ssh_inventory,
    ssh_negotiation,
    tls_inventory,
    tls_negotiation,
    tls_server_library,
    tls_x509,
)
from pqlatte.claims import Check, Claim, LoadedClaims
from pqlatte.clients import CLIENTS
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.formats import Document, when
from pqlatte.packs import AttackPack
from pqlatte.report import PackRun, Report, Reproduction
from pqlatte.scan import run_scan
from pqlatte.scope import LoadedScope, Resolver, resolve
from pqlatte.ssh import PQ_KEX
from pqlatte.tls_suites import Version
from pqlatte.verdict import Verdict


class ClaimVerdict(StrEnum):
    """confirmed: all that the claim says was seen. refuted: a counterexample was seen.
    inconclusive: neither, see the reason. not-testable: the claim names no check.
    """

    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"
    NOT_TESTABLE = "not-testable"


# The rules of ClaimResult._backed.
_BACKED: JsonDict = {
    "allOf": [
        when(
            "verdict",
            {"enum": [ClaimVerdict.CONFIRMED.value, ClaimVerdict.REFUTED.value]},
            then={"evidence": {"minItems": 1}},
        ),
        when(
            "verdict",
            {"const": ClaimVerdict.NOT_TESTABLE.value},
            then={"claim": {"properties": {"check": {"type": "null"}}}},
            otherwise={"claim": {"properties": {"check": {"type": "string"}}}},
        ),
    ]
}


class ClaimResult(BaseModel):
    """One claim and what the evidence says about it."""

    model_config = ConfigDict(frozen=True, extra="forbid", json_schema_extra=_BACKED)

    claim: Claim
    verdict: ClaimVerdict
    reason: str = Field(min_length=1)
    evidence: tuple[Evidence, ...] = Field(
        default=(), description="Needed for confirmed and refuted."
    )
    limits: str | None = Field(default=None, description="What a confirmation does not cover.")
    repeat: str | None = Field(
        default=None, description="The scan behind the verdict, as a shell command."
    )

    @model_validator(mode="after")
    def _backed(self) -> Self:
        if (self.claim.check is None) != (self.verdict is ClaimVerdict.NOT_TESTABLE):
            raise ValueError("not-testable is for claims without a check, and only for them")
        decided = self.verdict in {ClaimVerdict.CONFIRMED, ClaimVerdict.REFUTED}
        if decided and not self.evidence:
            raise ValueError(f"{self.verdict.value} needs evidence")
        return self


class ClaimsReport(Document):
    """What `pqlatte claims check --format json` writes."""

    tool: str = Field(default="pqlatte", description="Always pqlatte.")
    tool_version: str = Field(default=__version__, description="Release that wrote the file.")
    name: str = Field(description="The name in the claims file.")
    claims_sha256: str = Field(description="Of the claims file.")
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    results: tuple[ClaimResult, ...] = Field(min_length=1)
    scan: Report | None = Field(
        default=None, description="Everything the packs saw. Null: no claim could be tested."
    )

    def count(self, verdict: ClaimVerdict) -> int:
        return sum(r.verdict is verdict for r in self.results)


@dataclass(frozen=True)
class Judgement:
    verdict: ClaimVerdict
    reason: str
    evidence: tuple[Evidence, ...] = ()


def _confirmed(reason: str, *evidence: Evidence) -> Judgement:
    return Judgement(ClaimVerdict.CONFIRMED, reason, evidence)


def _refuted(reason: str, *evidence: Evidence) -> Judgement:
    return Judgement(ClaimVerdict.REFUTED, reason, evidence)


def _unclear(reason: str, *evidence: Evidence) -> Judgement:
    return Judgement(ClaimVerdict.INCONCLUSIVE, reason, evidence)


def _by_profile(run: PackRun) -> dict[str, Evidence]:
    return {str(e.data["profile"]): e for e in run.checks if "profile" in e.data}


def _names(ev: Evidence, key: str) -> list[str]:
    value = ev.data.get(key)
    return [str(v) for v in value] if isinstance(value, list) else []


# --- pq-by-default ------------------------------------------------------------


def _outcomes(findings: list[Finding]) -> str:
    """What the clients ended up with. The first evidence is each one's own handshake."""
    by: dict[str, list[str]] = {}
    for f in findings:
        data = f.evidence[0].data
        got = str(data.get("group")) if data.get("ok") else "refused"
        by.setdefault(got, []).append(f.peer_profile)
    return "; ".join(f"{got}: {', '.join(clients)}" for got, clients in by.items())


def _handshakes(findings: list[Finding]) -> tuple[Evidence, ...]:
    """Each client's own handshake under its name, then the probes they share, once."""
    own = [
        f.evidence[0].model_copy(update={"summary": f"{f.peer_profile}: {f.evidence[0].summary}"})
        for f in findings
    ]
    shared: list[Evidence] = []
    for f in findings:
        shared += [e for e in f.evidence[1:] if e not in shared]
    return (*own, *shared)


def _pq_by_default(claim: Claim, run: PackRun) -> Judgement:
    # The packs also replay offers that no client sends by default.
    real = ssh_negotiation.PROFILES if claim.protocol == "ssh" else CLIENTS
    wanted = claim.clients or tuple(real)
    found = [f for f in run.findings if f.peer_profile in wanted]
    without = [f for f in found if f.verdict in {Verdict.ABSENT, Verdict.SUPPORTED}]
    if without:
        return _refuted(
            f"{len(without)} of {len(wanted)} clients did not get a post-quantum key exchange ("
            f"{_outcomes(without)})",
            *_handshakes(without),
        )
    got = [f for f in found if f.verdict.at_least(Verdict.NEGOTIATED)]
    if len(got) < len(wanted):
        unclear = [f"{f.peer_profile} ({f.reason})" for f in found if f not in got]
        return _unclear(f"not known for {', '.join(unclear) or 'some clients'}")
    return _confirmed(
        f"{len(got)} of {len(wanted)} clients got a post-quantum key exchange ({_outcomes(got)})",
        *_handshakes(got),
    )


# --- pq-only, accepts, min-version ----------------------------------------------


def _pq_only_tls(run: PackRun) -> Judgement:
    checks = _by_profile(run)
    groups = checks[tls_inventory.GROUPS]
    old = [checks[v] for v in Version if v is not Version.TLS1_3]
    classic = [g for g in _names(groups, "groups") if not classical.is_pq(g)]
    accepted = [e for e in old if e.data["ok"]]
    if classic or accepted:
        why = [f"TLS 1.3 accepts {', '.join(classic)}"] if classic else []
        why += [f"{e.data['version']} is accepted and has no post-quantum" for e in accepted]
        return _refuted("; ".join(why), *([groups] if classic else []), *accepted)
    open_ = [e for e in old if e.kind is EvidenceKind.ERROR]
    if not groups.data.get("complete"):
        open_.append(groups)
    if open_:
        return _unclear("; ".join(e.summary for e in open_), *open_)
    return _confirmed(
        f"TLS 1.3 accepts only {', '.join(_names(groups, 'groups'))}; older versions are refused",
        groups,
        *old,
    )


def _pq_only_ssh(run: PackRun) -> Judgement:
    ev = _by_profile(run)["kex"]
    listed = _names(ev, "listed")
    if not listed:
        return _unclear(ev.summary, ev)
    classic = [k for k in listed if classical.family(k) is not None]
    if classic:
        return _refuted(f"the server also offers {', '.join(classic)}", ev)
    unknown = [k for k in listed if k not in PQ_KEX]
    if unknown:
        return _unclear(f"not known whether post-quantum: {', '.join(unknown)}", ev)
    return _confirmed(f"the server offers only {', '.join(listed)}", ev)


def _pq_only(claim: Claim, run: PackRun) -> Judgement:
    return _pq_only_ssh(run) if claim.protocol == "ssh" else _pq_only_tls(run)


def _alive(checks: Mapping[str, Evidence]) -> bool:
    """The server completed something, so its refusals mean what they say."""
    return any(e.data.get("ok") for e in checks.values())


def _accepts(claim: Claim, run: PackRun) -> Judgement:
    checks = _by_profile(run)
    ssh = claim.protocol == "ssh"
    ev = checks["kex" if ssh else tls_inventory.GROUPS]
    has = _names(ev, "listed" if ssh else "groups")
    missing = [a for a in claim.wanted if a not in has]
    verb = "lists" if ssh else "accepts"
    if not missing:
        return _confirmed(f"the server {verb} {', '.join(claim.wanted)}", ev)
    if ssh:
        complete = bool(has)  # the server sends its whole list at once
    elif has:
        complete = bool(ev.data.get("complete"))
    else:
        complete = ev.kind is not EvidenceKind.ERROR and _alive(checks)
    if not complete:
        return _unclear(f"{', '.join(missing)}: {ev.summary}", ev)
    return _refuted(
        f"not accepted: {', '.join(missing)}; the server {verb} {', '.join(has) or 'none'}", ev
    )


def _min_version(claim: Claim, run: PackRun) -> Judgement:
    if claim.minimum is None:
        raise ValueError("min-version needs a minimum")  # the claim's model sees to it
    checks = _by_profile(run)
    order = list(Version)
    at = order.index(claim.minimum)
    below, rest = [checks[v] for v in order[:at]], [checks[v] for v in order[at:]]
    accepted = [e for e in below if e.data["ok"]]
    if accepted:
        return _refuted(
            f"accepted: {', '.join(str(e.data['version']) for e in accepted)}", *accepted
        )
    open_ = [e for e in below if e.kind is EvidenceKind.ERROR]
    if open_:
        return _unclear("; ".join(e.summary for e in open_), *open_)
    good = [e for e in rest if e.data["ok"]]
    if not good:
        return _unclear("no version was accepted, so the refusals prove nothing", *rest)
    return _confirmed(
        f"accepted: {', '.join(str(e.data['version']) for e in good)}; everything older is refused",
        *good,
        *below,
    )


# --- pq-certificate, library-correct ---------------------------------------------


def _pq_certificate(_: Claim, run: PackRun) -> Judgement:
    checks = _by_profile(run)
    ev = checks["ml-dsa"]
    chain = tls_x509.chain_of(ev)
    if chain and chain[0].pq_key:
        rest = "" if all(c.pq_signature for c in chain) else ", but part of the chain is classical"
        return _confirmed(
            f"a client that offers ML-DSA gets {chain[0].key_name}, "
            f"signed {chain[0].signature_name}{rest}",
            ev,
        )
    if chain and chain[0].key == "unknown":
        return _unclear(ev.summary, ev)
    if chain:
        return _refuted(f"a client that offers ML-DSA gets {chain[0].key_name}", ev)
    if ev.kind is EvidenceKind.ERROR or not _alive(checks):
        return _unclear(ev.summary, ev)
    others = [e for e in checks.values() if e.data.get("ok")]
    return _refuted("a client that offers only ML-DSA is refused, others are served", ev, *others)


def _library_correct(_: Claim, run: PackRun) -> Judgement:
    problems = [e for e in run.checks if e.kind is EvidenceKind.ERROR]
    if problems:
        return _unclear("; ".join(e.summary for e in problems), *problems)
    failed = [e for e in run.checks if e.outcome is Outcome.FAILED]
    file = [e for e in run.checks if e.kind is EvidenceKind.LIBRARY]
    if failed:
        return _refuted("; ".join(e.summary for e in failed), *file, *failed)
    if not any(f.verdict is Verdict.VERIFIED for f in run.findings):
        return _unclear("no client got a verified key exchange")
    return _confirmed("; ".join(e.summary for e in run.checks), *run.checks)


# --- the table --------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    summary: str
    packs: Mapping[str, type[AttackPack]]  # protocol -> the pack that measures it
    judge: Callable[[Claim, PackRun], Judgement]
    limits: str


RULES: dict[Check, Rule] = {
    Check.PQ_BY_DEFAULT: Rule(
        "every client that offers a post-quantum key exchange gets one",
        {"tls": tls_negotiation.TlsPqNegotiationPack, "ssh": ssh_negotiation.SshPqKexPack},
        _pq_by_default,
        "The replayed offers only: other clients, and other settings of these, can get another"
        " answer. Clients without post-quantum still connect classically.",
    ),
    Check.PQ_ONLY: Rule(
        "no classical key exchange is accepted, in any version",
        {"tls": tls_inventory.TlsInventoryPack, "ssh": ssh_inventory.SshInventoryPack},
        _pq_only,
        "What this OpenSSL can offer (TLS) or what the server lists (SSH). Logging of refused"
        " clients is not visible from outside.",
    ),
    Check.ACCEPTS: Rule(
        "the server accepts each of these groups or key exchanges",
        {"tls": tls_inventory.TlsInventoryPack, "ssh": ssh_inventory.SshInventoryPack},
        _accepts,
        "Accepted when a client asks for it, which does not mean that clients get it. For SSH"
        " it is the server's own list.",
    ),
    Check.MIN_VERSION: Rule(
        "no protocol version below this one is accepted",
        {"tls": tls_inventory.TlsInventoryPack},
        _min_version,
        "The cipher suites that this OpenSSL can offer.",
    ),
    Check.PQ_CERTIFICATE: Rule(
        "a client that offers ML-DSA gets a certificate with an ML-DSA key",
        {"tls": tls_x509.TlsX509Pack},
        _pq_certificate,
        "Whether clients trust the certificate is not checked.",
    ),
    Check.LIBRARY_CORRECT: Rule(
        "the ML-KEM of the library that the server runs passes its tests (on the server only)",
        {"tls": tls_server_library.TlsServerLibraryPack},
        _library_correct,
        "Known-answer and rejection tests of one file. Not a FIPS 140 validation, and no test"
        " of side channels.",
    ),
}


def _pack(check: Check, protocol: str) -> type[AttackPack]:
    return RULES[check].packs[protocol]


def judge(claim: Claim, run: PackRun | None, timeout_s: float = 10.0) -> ClaimResult:
    """The verdict on one claim from the run of its pack."""
    if claim.check is None or claim.target is None or run is None:
        return ClaimResult(
            claim=claim,
            verdict=ClaimVerdict.NOT_TESTABLE,
            reason="no check named: ask for documents",
        )
    rule = RULES[claim.check]
    found = _unclear(f"the pack failed: {run.error}") if run.error else rule.judge(claim, run)
    again = Reproduction(
        targets=(claim.target,), packs=(run.pack,), peers=claim.clients, timeout_s=timeout_s
    )
    return ClaimResult(
        claim=claim,
        verdict=found.verdict,
        reason=found.reason,
        evidence=found.evidence,
        limits=rule.limits,
        repeat=again.command(scoped=True),
    )


def check_claims(
    claims: LoadedClaims,
    scope: LoadedScope | None,
    timeout_s: float = 10.0,
    resolver: Resolver = resolve,
) -> ClaimsReport:
    """Measure what the claims are about, once, and judge each of them.

    Raises ScopeError before any connection if a target is not authorized. A
    claims file grants nothing.
    """
    started = datetime.now(UTC)
    only: dict[str, set[str]] = {}
    packs: dict[str, type[AttackPack]] = {}
    for claim in claims.file.claim:
        if claim.check is not None and claim.target is not None:
            cls = _pack(claim.check, claim.protocol)
            packs[cls.info.name] = cls
            only.setdefault(claim.target, set()).add(cls.info.name)
    scan = None
    runs: dict[tuple[str, str], PackRun] = {}
    if only:
        scan = run_scan(
            list(only), packs, timeout_s=timeout_s, scope=scope, resolver=resolver, only=only
        )
        runs = {(r.target, r.pack): r for r in scan.runs}
    results = []
    for claim in claims.file.claim:
        run = None
        if claim.check is not None and claim.target is not None:
            run = runs[claim.target, _pack(claim.check, claim.protocol).info.name]
        results.append(judge(claim, run, timeout_s))
    return ClaimsReport(
        name=claims.file.name,
        claims_sha256=claims.sha256,
        started_at=started,
        results=tuple(results),
        scan=scan,
    )
