"""Which TLS versions and cipher suites a server accepts.

A server picks one suite per handshake. So for each version the pack offers
everything the client knows, notes the choice, offers the rest, and goes on
until the server refuses: one connection per accepted suite, plus one.
"""

from collections import Counter
from collections.abc import Callable, Iterator
from typing import ClassVar

from pqlatte import targets
from pqlatte.engines.openssl import OpenSSLEngine, Selection, SuiteEngine
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.tls_suites import PROBED_CIPHERS, Suite, Version, Weakness
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 443
# Alerts that mean "not this version" or "none of these suites".
REFUSALS = frozenset({"protocol_version", "handshake_failure", "insufficient_security"})

DEPRECATED = "deprecated-version"
RFC_9325 = "https://www.rfc-editor.org/rfc/rfc9325"

_VULNERABILITIES: dict[str, tuple[str, str, Severity, tuple[str, ...]]] = {
    Weakness.NO_ENCRYPTION: (
        "tls-no-encryption",
        "cipher suites without encryption accepted",
        Severity.HIGH,
        (RFC_9325,),
    ),
    Weakness.ANONYMOUS: (
        "tls-anonymous",
        "cipher suites without server authentication accepted",
        Severity.HIGH,
        ("https://www.rfc-editor.org/rfc/rfc5246",),
    ),
    Weakness.CIPHER: (
        "tls-weak-cipher",
        "RC4 or 64-bit block cipher accepted",
        Severity.MEDIUM,
        (RFC_9325, "https://csrc.nist.gov/news/2023/nist-to-withdraw-sp-800-67-rev-2"),
    ),
    DEPRECATED: (
        "tls-deprecated-version",
        "SSL 3.0, TLS 1.0 or TLS 1.1 accepted",
        Severity.LOW,
        ("https://www.rfc-editor.org/rfc/rfc7568", "https://www.rfc-editor.org/rfc/rfc8996"),
    ),
}


def _key_exchanges(suites: list[Suite]) -> str:
    counts = Counter(s.key_exchange for s in suites)
    return ", ".join(f"{kx} {n}" for kx, n in sorted(counts.items()))


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _remarks(version: Version, accepted: list[Suite], offered: tuple[Suite, ...]) -> list[str]:
    notes = []
    if version is not Version.TLS1_3:
        notes.append(f"key exchange {_key_exchanges(accepted)}")
        notes.append("no post-quantum key exchange exists in this version")
        if any(s.key_exchange == "RSA" for s in accepted):
            notes.append("RSA key transport has no forward secrecy")
        missing = [c for c in PROBED_CIPHERS if c not in {s.cipher for s in offered}]
        if missing:
            notes.append(f"not checked, this OpenSSL cannot offer {', '.join(missing)}")
    return notes


def _not_accepted(engine: str, version: Version, why: str, refused: bool) -> Evidence:
    """A refusal is a result: good for a deprecated version, a plain fact otherwise."""
    outcome = Outcome.PASSED if refused and version.deprecated else Outcome.OBSERVED
    return Evidence(
        kind=EvidenceKind.INVENTORY if refused else EvidenceKind.ERROR,
        engine=engine,
        summary=f"{version.label}: {'refused' if refused else 'not checked'} ({why})",
        outcome=outcome,
        data={"profile": version.value, "ok": False},
    )


def _why_none(version: Version, last: Selection) -> tuple[str, bool]:
    if last.version is not None and last.version is not version:
        return f"answered with {last.version.label}", True
    if last.peer_alert in REFUSALS:
        return last.peer_alert, True
    return last.peer_alert or last.error or "no answer", False


def version_evidence(
    engine: str,
    version: Version,
    offered: tuple[Suite, ...],
    accepted: list[Suite],
    last: Selection,
) -> Evidence:
    """One version's result. ``last`` is the answer that ended the enumeration."""
    why, refused = _why_none(version, last)
    if not accepted:
        return _not_accepted(engine, version, why, refused)
    complete = refused or len(accepted) == len(offered)
    problems: dict[str, list[str]] = {}
    if version.deprecated:
        problems[DEPRECATED] = [version.label]
    for suite in accepted:
        for weakness in sorted(suite.weaknesses):
            problems.setdefault(weakness, []).append(suite.name)
    outcome = Outcome.PASSED if complete else Outcome.OBSERVED
    notes = [_plural(len(accepted), "suite") + ("" if complete else f", list cut short ({why})")]
    if problems:
        outcome = Outcome.FAILED
        notes += [
            "deprecated version" if p == DEPRECATED else f"{p}: {', '.join(names)}"
            for p, names in problems.items()
        ]
    return Evidence(
        kind=EvidenceKind.INVENTORY,
        engine=engine,
        summary=f"{version.label}: "
        + "; ".join([*notes, *(remarks := _remarks(version, accepted, offered))]),
        outcome=outcome,
        data={
            "profile": version.value,
            "ok": True,
            "version": version.label,
            "complete": complete,
            "offered": len(offered),
            "suites": [s.model_dump() for s in accepted],
            "problems": {p: list(names) for p, names in problems.items()},
            "remarks": list(remarks),
        },
    )


def suites_of(ev: Evidence) -> list[Suite]:
    raw = ev.data.get("suites")
    return [Suite.model_validate(s) for s in raw] if isinstance(raw, list) else []


def _problems(ev: Evidence) -> set[str]:
    raw = ev.data.get("problems")
    return set(raw) if isinstance(raw, dict) else set()


def digests(checks: tuple[Evidence, ...]) -> dict[str, str]:
    """Version -> stable line, for ground truth."""
    out = {}
    for ev in checks:
        if ev.data["ok"]:
            names = " ".join(sorted(s.name for s in suites_of(ev)))
            line = f"{ev.outcome.value} {names}"
        else:
            line = "refused" if ev.kind is EvidenceKind.INVENTORY else "unchecked"
        out[str(ev.data["profile"])] = line
    return out


class TlsInventoryPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-inventory",
        version="0.1.0",
        summary="TLS: which protocol versions and cipher suites are accepted",
        surfaces=frozenset({Surface.TLS}),
        references=(
            RFC_9325,
            "https://www.rfc-editor.org/rfc/rfc8996",
        ),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(Version)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT

    def __init__(self, engine_factory: Callable[[], SuiteEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - set(Version))
        if unknown:
            known = ", ".join(Version)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {known})")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)
        checks = []
        for version in map(Version, ctx.peer_profiles):
            offered = engine.suites(version)
            if not offered:
                why = "this OpenSSL cannot offer it"
                checks.append(_not_accepted(engine.name, version, why, refused=False))
                continue
            accepted, last = _enumerate(ctx, engine, (host, port), version, offered)
            checks.append(version_evidence(engine.name, version, offered, accepted, last))
        yield from checks
        for problem, (slug, title, severity, references) in _VULNERABILITIES.items():
            proof = tuple(ev for ev in checks if problem in _problems(ev))
            if proof:
                yield Vulnerability(
                    id=slug,
                    title=title,
                    target=ctx.target,
                    severity=severity,
                    evidence=proof,
                    references=references,
                )


def _enumerate(
    ctx: RunContext,
    engine: SuiteEngine,
    address: tuple[str, int],
    version: Version,
    offered: tuple[Suite, ...],
) -> tuple[list[Suite], Selection]:
    """The accepted suites in the order the server chose them, and its last answer."""
    left = {s.id: s for s in offered}
    accepted: list[Suite] = []
    while True:
        ctx.before_connection()
        seen = engine.select(*address, version, tuple(left.values()), ctx.timeout_s)
        if seen.version is not version or seen.suite_id not in left:
            return accepted, seen
        accepted.append(left.pop(seen.suite_id))
        if not left:
            return accepted, seen
