"""Which TLS versions, cipher suites and TLS 1.3 key-exchange groups a server accepts.

A server picks one suite per handshake. So for each version the pack offers
everything the client knows, notes the choice, offers the rest, and goes on
until the server refuses: one connection per accepted suite, plus one. The groups
of TLS 1.3 are found the same way.
"""

from collections import Counter
from collections.abc import Callable, Iterator
from typing import ClassVar, Protocol

from pydantic import JsonValue

from pqlatte import targets, tls
from pqlatte.classical import is_pq
from pqlatte.engines.openssl import Handshake, OpenSSLEngine, Selection, SuiteEngine, TlsEngine
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.tls_suites import PROBED_CIPHERS, Suite, Version, Weakness
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 443
REFUSALS = tls.REFUSALS
# RFC 7435: mail servers encrypt without checking each other's certificate, so one that
# also takes suites without any is no easier to impersonate. Mail programs do check, and
# they use port 587.
SUBMISSION_PORT = 587
RFC_7435 = "https://www.rfc-editor.org/rfc/rfc7435"
# The peer profile that asks for groups, next to one profile per version.
GROUPS = "tls1.3-groups"
PROFILES = (*Version, GROUPS)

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


class InventoryEngine(SuiteEngine, TlsEngine, Protocol):
    """Suites by version and handshakes by group."""


def group_evidence(engine: str, accepted: list[str], last: Handshake | None) -> Evidence:
    """The TLS 1.3 groups. ``last`` ended the list; None if nothing was left to offer."""
    why = "" if last is None else last.peer_alert or "no answer"
    complete = last is None or why in REFUSALS
    data: dict[str, JsonValue] = {"profile": GROUPS, "ok": bool(accepted)}
    if not accepted:
        return Evidence(
            kind=EvidenceKind.INVENTORY if complete else EvidenceKind.ERROR,
            engine=engine,
            summary=f"TLS 1.3 groups: {'refused' if complete else 'not checked'} ({why})",
            data=data,
        )
    pq = [g for g in accepted if is_pq(g)]
    names = f"post-quantum {', '.join(pq) or 'none'}"
    names += f"; classical {', '.join(g for g in accepted if not is_pq(g)) or 'none'}"
    return Evidence(
        kind=EvidenceKind.INVENTORY,
        engine=engine,
        summary=f"TLS 1.3 groups: {names}" + ("" if complete else f"; list cut short ({why})"),
        outcome=Outcome.PASSED if complete else Outcome.OBSERVED,
        data=data | {"complete": complete, "offered": list(tls.GROUPS), "groups": list(accepted)},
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
        groups = ev.data.get("groups")
        if isinstance(groups, list):
            line = " ".join(["groups", *sorted(map(str, groups))])
        elif ev.data["ok"]:
            names = " ".join(sorted(s.name for s in suites_of(ev)))
            line = f"{ev.outcome.value} {names}"
        else:
            line = "refused" if ev.kind is EvidenceKind.INVENTORY else "unchecked"
        out[str(ev.data["profile"])] = line
    return out


class TlsInventoryPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-inventory",
        version="0.2.0",
        summary="TLS: which protocol versions, cipher suites and key-exchange groups are accepted",
        surfaces=frozenset({Surface.TLS}),
        references=(
            RFC_9325,
            "https://www.rfc-editor.org/rfc/rfc8996",
        ),
    )
    default_profiles: ClassVar[tuple[str, ...]] = PROFILES
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT
    starttls: ClassVar[bool] = True

    def __init__(self, engine_factory: Callable[[], InventoryEngine] = OpenSSLEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - set(PROFILES))
        if unknown:
            use = ", ".join(PROFILES)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {use})")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)
        checks = []
        for profile in ctx.peer_profiles:
            if profile == GROUPS:
                accepted_groups, end = _enumerate_groups(ctx, engine, (host, port))
                checks.append(group_evidence(engine.name, accepted_groups, end))
                continue
            version = Version(profile)
            offered = engine.suites(version)
            if not offered:
                why = "this OpenSSL cannot offer it"
                checks.append(_not_accepted(engine.name, version, why, refused=False))
                continue
            accepted, last = _enumerate(ctx, engine, (host, port), version, offered)
            checks.append(version_evidence(engine.name, version, offered, accepted, last))
        yield from checks
        known = dict(_VULNERABILITIES)
        if targets.starttls(ctx.target) == "smtp" and port != SUBMISSION_PORT:
            slug, title, _, references = known[Weakness.ANONYMOUS]
            known[Weakness.ANONYMOUS] = (slug, title, Severity.LOW, (*references, RFC_7435))
        for problem, (slug, title, severity, references) in known.items():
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


def _enumerate_groups(
    ctx: RunContext, engine: TlsEngine, address: tuple[str, int]
) -> tuple[list[str], Handshake | None]:
    """The accepted groups in the order the server chose them, and the answer that ended it."""
    left = list(tls.GROUPS)
    accepted: list[str] = []
    while left:
        ctx.before_connection()
        seen = engine.handshake(*address, tls.offer(*left), ctx.timeout_s)
        group = tls.canonical(seen.group or "")
        if group not in left:
            return accepted, seen
        accepted.append(group)
        left.remove(group)
    return accepted, None
