"""TLS 1.3 hybrid key shares: does the server check what the client sends?

A server can negotiate ML-KEM and still skip the input checks FIPS 203 and
RFC 8446 require. The probes are tlsfuzzer's; this pack adds the controls
and the judgement. For each hybrid group: a normal handshake must work, then
the malformed shares are sent, then the normal handshake must still work.
Without both controls a refusal proves nothing and the group is reported as
not checked, never as passed.
"""

from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import keyshare, targets
from pqlatte.engines.tlsfuzzer import ProbeEngine, TlsFuzzerEngine
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.keyshare import KeyShareScan, Part, Reaction
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 443
FIPS_203 = "https://csrc.nist.gov/pubs/fips/203/final"
RFC_8446 = "https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2"
DRAFT = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"

# Severity says what was seen, not the worst case: the pack does not show key
# recovery. An off-curve point matters most if the server reuses its ECDH key,
# which it cannot see, hence medium; the others are missing mandatory checks.
_WEAKNESSES: dict[Part, tuple[str, str, Severity, str]] = {
    Part.CLASSICAL: (
        "tls-classical-share-unchecked",
        "server uses an invalid classical key share (off-curve point or all-zero X25519)",
        Severity.MEDIUM,
        RFC_8446,
    ),
    Part.PQ: (
        "tls-mlkem-key-unchecked",
        "server encapsulates to an ML-KEM key that fails the FIPS 203 modulus check",
        Severity.LOW,
        FIPS_203,
    ),
    Part.LENGTH: (
        "tls-key-share-length-unchecked",
        "server uses a hybrid key share of the wrong length",
        Severity.LOW,
        DRAFT,
    ),
}


def _not_checked(engine: str, group: str, why: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.ERROR,
        engine=engine,
        summary=f"{group}: not checked, {why}",
        data={"group": group, "ok": False},
    )


def scan_evidence(engine: str, scan: KeyShareScan) -> Evidence:
    """FAILED on any used bad key; PASSED only if every probe was clearly refused."""
    total = len(scan.reactions)
    notes = scan.remarks()
    if scan.missing_checks:
        outcome = Outcome.FAILED
        used = {p: len(scan.accepted(p)) for p in scan.missing_checks}
        parts = ", ".join(f"{n} {p.value}" for p, n in used.items())
        summary = f"{scan.group}: {sum(used.values())} of {total} invalid shares used ({parts})"
    elif scan.conclusive:
        outcome = Outcome.PASSED
        summary = f"{scan.group}: no invalid key used in {total} probes"
    else:
        outcome = Outcome.OBSERVED
        summary = f"{scan.group}: not checked"
    if unclear := scan.with_reaction(Reaction.UNCLEAR):
        notes.append(f"{len(unclear)} probes without a clear answer")
    if not scan.alive_after:
        notes.append("normal handshake failed after the probes")
    return Evidence(
        kind=EvidenceKind.INPUT_VALIDATION,
        engine=engine,
        summary="; ".join([summary, *notes]),
        outcome=outcome,
        data=scan.data(),
    )


def digests(checks: tuple[Evidence, ...]) -> dict[str, str]:
    """Group -> stable line, for ground truth; ``unchecked`` if its control failed."""
    return {
        str(ev.data["group"]): keyshare.digest(KeyShareScan.from_data(ev.data))
        if ev.kind is EvidenceKind.INPUT_VALIDATION
        else "unchecked"
        for ev in checks
    }


class TlsKeyShareChecksPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-key-share-checks",
        version="0.1.0",
        summary="TLS 1.3: are malformed ML-KEM hybrid key shares refused",
        surfaces=frozenset({Surface.TLS}),
        references=(FIPS_203, RFC_8446, DRAFT, "https://github.com/tlsfuzzer/tlsfuzzer"),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(keyshare.GROUPS)
    activity: ClassVar[Activity] = Activity.ACTIVE
    default_port: ClassVar[int | None] = DEFAULT_PORT
    # Sends malformed input and needs an extra tool, so it only runs when asked for.
    opt_in: ClassVar[bool] = True

    def __init__(self, engine_factory: Callable[[], ProbeEngine] = TlsFuzzerEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - keyshare.GROUPS.keys())
        if unknown:
            known = ", ".join(keyshare.GROUPS)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {known})")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)

        def probe(names: list[str]) -> dict[str, str | None]:
            if ctx.limiter is None:
                return engine.run(host, port, names, ctx.timeout_s)
            # The script has no rate option, so a limited run starts it once per probe.
            results: dict[str, str | None] = {}
            for name in names:
                ctx.before_connection()
                results |= engine.run(host, port, [name], ctx.timeout_s)
            return results

        def controls(groups: list[str]) -> dict[str, str | None]:
            names = [keyshare.control_name(g) for g in groups]
            return keyshare.alive(probe(names), groups)

        before = controls(list(ctx.peer_profiles))
        ready = [g for g, error in before.items() if error is None]
        for group, error in before.items():
            if error is not None:
                yield _not_checked(engine.name, group, f"normal handshake failed: {error}")
        if not ready:
            return

        names = [n for g in ready for n in keyshare.probe_names(g)]
        results = probe(names)
        after = controls(ready)
        checks = [
            scan_evidence(engine.name, KeyShareScan.build(g, results, after[g] is None))
            for g in ready
        ]
        yield from checks
        yield from self._vulnerabilities(ctx.target, checks)

    @staticmethod
    def _vulnerabilities(target: str, checks: list[Evidence]) -> Iterator[Vulnerability]:
        for part, (slug, title, severity, reference) in _WEAKNESSES.items():
            proof = tuple(
                ev for ev in checks if part in KeyShareScan.from_data(ev.data).missing_checks
            )
            if proof:
                yield Vulnerability(
                    id=slug,
                    title=title,
                    target=target,
                    severity=severity,
                    evidence=proof,
                    references=(reference,),
                )
