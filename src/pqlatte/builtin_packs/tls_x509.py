"""Which certificates a TLS server presents, and whether they are sound.

A server can hold several certificates and picks one by the signature
algorithms the client offers. One handshake would show only one of them, so
there is one per algorithm family: RSA, elliptic curves and ML-DSA.
"""

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import ClassVar

from pqlatte import pki, targets
from pqlatte.engines.openssl import CertificateEngine, OpenSSLEngine, PeerCertificates
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.pki import Certificate, Weakness
from pqlatte.scope import Activity
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 443

# Client offer -> signature algorithms, in OpenSSL's names. The SHA-1 schemes
# only exist up to TLS 1.2 and are there to reach old servers.
PROFILES: dict[str, tuple[str, ...]] = {
    "rsa": (
        *(f"rsa_pss_rsae_sha{n}" for n in (256, 384, 512)),
        *(f"rsa_pss_pss_sha{n}" for n in (256, 384, 512)),
        *(f"rsa_pkcs1_sha{n}" for n in (256, 384, 512)),
        "rsa_pkcs1_sha1",
    ),
    "ecc": (
        "ecdsa_secp256r1_sha256",
        "ecdsa_secp384r1_sha384",
        "ecdsa_secp521r1_sha512",
        "ed25519",
        "ed448",
        "ecdsa_sha1",
    ),
    "ml-dsa": ("mldsa44", "mldsa65", "mldsa87"),
}
# Alerts that mean "no certificate for this offer" rather than a broken peer.
REFUSALS = frozenset({"handshake_failure", "insufficient_security"})

SP_800_131A = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"
RFC_5280 = "https://www.rfc-editor.org/rfc/rfc5280"

_WEAKNESSES: dict[Weakness, tuple[str, str, Severity, str]] = {
    Weakness.KEY: (
        "x509-weak-key",
        "certificate key below 112 bits of security",
        Severity.MEDIUM,
        SP_800_131A,
    ),
    Weakness.SIGNATURE: (
        "x509-weak-signature-hash",
        "certificate signed with a hash that is not collision resistant",
        Severity.MEDIUM,
        SP_800_131A,
    ),
    Weakness.VALIDITY: (
        "x509-outside-validity",
        "certificate outside its validity period",
        Severity.LOW,
        RFC_5280,
    ),
}


def _no_certificate(engine: str, profile: str, seen: PeerCertificates) -> Evidence:
    refused = seen.peer_alert in REFUSALS
    why = seen.peer_alert or seen.error or "no answer"
    summary = f"{profile}: refused ({why})" if refused else f"{profile}: not checked ({why})"
    return Evidence(
        kind=EvidenceKind.CERTIFICATE if refused else EvidenceKind.ERROR,
        engine=engine,
        summary=summary,
        data={"profile": profile, "ok": False, "alert": seen.peer_alert},
    )


def _summary(profile: str, chain: list[Certificate], notes: list[str]) -> str:
    leaf = chain[0]
    facts = [
        f"{profile}: {leaf.key_name}",
        f"signed {leaf.signature_name}",
        f"until {leaf.not_after:%Y-%m-%d}",
        f"chain of {len(chain)} {pki.pq_summary(chain)}",
    ]
    return "; ".join([", ".join(facts), *notes])


def chain_evidence(
    engine: str, profile: str, host: str, seen: PeerCertificates, now: datetime
) -> Evidence:
    """FAILED on a weakness, PASSED only if every algorithm was recognised."""
    if not seen.ok or not seen.pems:
        return _no_certificate(engine, profile, seen)
    try:
        loaded = pki.load_chain(seen.pems)
        chain = [pki.describe(c) for c in loaded]
    except ValueError as exc:
        return Evidence(
            kind=EvidenceKind.ERROR,
            engine=engine,
            summary=f"{profile}: not checked (malformed certificate: {exc})",
            data={"profile": profile, "ok": True},
        )
    found = pki.problems(chain, now)
    unknown = pki.unknown_strength(chain)
    remarks = pki.link_remarks(loaded)
    if len(chain) == 1 and chain[0].self_issued:
        remarks.append("self-signed")
    if not pki.covers(chain[0], host):
        remarks.append(f"not issued for {host}")
    outcome = Outcome.PASSED
    if found:
        outcome = Outcome.FAILED
    elif unknown:
        outcome = Outcome.OBSERVED
    notes = [f"certificate {p.position}: {p.detail}" for p in found]
    return Evidence(
        kind=EvidenceKind.CERTIFICATE,
        engine=engine,
        summary=_summary(profile, chain, [*notes, *unknown, *remarks]),
        outcome=outcome,
        data={
            "profile": profile,
            "ok": True,
            "version": seen.version,
            "signature_scheme": seen.signature_scheme,
            "chain": [c.model_dump(mode="json") for c in chain],
            "problems": [p.model_dump(mode="json") for p in found],
            "remarks": [*unknown, *remarks],
        },
    )


def chain_of(ev: Evidence) -> list[Certificate]:
    raw = ev.data.get("chain")
    return [Certificate.model_validate(c) for c in raw] if isinstance(raw, list) else []


def _weaknesses(ev: Evidence) -> set[Weakness]:
    raw = ev.data.get("problems")
    return {pki.Problem.model_validate(p).weakness for p in raw} if isinstance(raw, list) else set()


def digests(checks: tuple[Evidence, ...]) -> dict[str, str]:
    """Profile -> stable line, for ground truth."""
    out = {}
    for ev in checks:
        chain = chain_of(ev)
        if chain:
            links = " < ".join(f"{c.key_name}:{c.signature_name}" for c in chain)
            weak = ",".join(sorted(_weaknesses(ev))) or "none"
            line = f"{ev.outcome.value} {ev.data['signature_scheme']} [{links}] weak={weak}"
        else:
            line = "refused" if ev.kind is EvidenceKind.CERTIFICATE else "unchecked"
        out[str(ev.data["profile"])] = line
    return out


class TlsX509Pack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-x509",
        version="0.1.1",
        summary="TLS: which certificates are served for RSA, ECC and ML-DSA clients",
        surfaces=frozenset({Surface.TLS}),
        references=(
            RFC_5280,
            SP_800_131A,
            "https://csrc.nist.gov/pubs/ir/8547/final",
            "https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/",
        ),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT
    starttls: ClassVar[bool] = True

    def __init__(
        self,
        engine_factory: Callable[[], CertificateEngine] = OpenSSLEngine,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._engine_factory = engine_factory
        self._now = now

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - PROFILES.keys())
        if unknown:
            known = ", ".join(PROFILES)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {known})")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)
        checks = []
        for profile in ctx.peer_profiles:
            ctx.before_connection()
            seen = engine.certificates(host, port, PROFILES[profile], ctx.timeout_s)
            checks.append(chain_evidence(engine.name, profile, host, seen, self._now()))
        yield from checks
        for weakness, (slug, title, severity, reference) in _WEAKNESSES.items():
            proof = tuple(ev for ev in checks if weakness in _weaknesses(ev))
            if proof:
                yield Vulnerability(
                    id=slug,
                    title=title,
                    target=ctx.target,
                    severity=severity,
                    evidence=proof,
                    references=(reference,),
                )
