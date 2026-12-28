"""Which algorithms an SSH server lists, and which host keys it holds.

A server sends its lists before anything is agreed, so one connection shows all
of them. The size of an RSA host key is not in the list: the pack then makes one
key exchange per kind of host key and never authenticates.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import ClassVar

from pydantic import JsonValue

from pqlatte import classical, ssh_algorithms, targets
from pqlatte.engines.openssh import HostKey, OpenSSHEngine, ServerAlgorithms, SshInventoryEngine
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.vuln import Severity, Vulnerability

DEFAULT_PORT = 22
RFC_9142 = "https://www.rfc-editor.org/rfc/rfc9142"
SP_800_131A = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"


@dataclass(frozen=True)
class _Category:
    label: str
    weakness: Callable[[str], str | None]
    slug: str
    title: str
    severity: Severity
    references: tuple[str, ...]


CATEGORIES: dict[str, _Category] = {
    "kex": _Category(
        "key exchange",
        ssh_algorithms.kex_weakness,
        "ssh-weak-kex",
        "key exchange that RFC 9142 advises against",
        Severity.MEDIUM,
        (RFC_9142,),
    ),
    "host-key": _Category(
        "host key",
        ssh_algorithms.host_key_weakness,
        "ssh-weak-host-key",
        "host key below 112 bits of security, or signing with SHA-1",
        Severity.MEDIUM,
        ("https://www.rfc-editor.org/rfc/rfc8332", SP_800_131A),
    ),
    "cipher": _Category(
        "cipher",
        ssh_algorithms.cipher_weakness,
        "ssh-weak-cipher",
        "RC4, a 64-bit block cipher or no encryption offered",
        Severity.MEDIUM,
        ("https://www.rfc-editor.org/rfc/rfc8758", SP_800_131A),
    ),
    "mac": _Category(
        "MAC",
        ssh_algorithms.mac_weakness,
        "ssh-weak-mac",
        "MD5-based MAC or none offered",
        Severity.LOW,
        ("https://www.rfc-editor.org/rfc/rfc6151",),
    ),
}


def key_name(key: HostKey) -> str:
    return f"RSA-{key.bits}" if key.bits else key.type


def key_kinds(algorithms: tuple[str, ...]) -> list[tuple[str, ...]]:
    """Signature algorithms grouped by key: one RSA key serves up to three of them."""
    plain = [a for a in algorithms if "-cert" not in a]
    rsa = tuple(a for a in plain if a.startswith(("ssh-rsa", "rsa-sha2-")))
    others = [(a,) for a in plain if (a not in rsa and classical.family(a)) or classical.is_pq(a)]
    return ([rsa] if rsa else []) + others


def _evidence(
    engine: str,
    category: str,
    names: tuple[str, ...],
    judged: tuple[list[str], list[str]],
    data: dict[str, JsonValue],
) -> Evidence:
    """FAILED on a weakness, PASSED only if everything listed could be judged."""
    problems, notes = judged
    outcome = Outcome.PASSED if names and not notes else Outcome.OBSERVED
    if problems:
        outcome = Outcome.FAILED
    label = CATEGORIES[category].label
    summary = "; ".join([f"{label}: {', '.join(names) or 'nothing listed'}", *problems, *notes])
    return Evidence(
        kind=EvidenceKind.INVENTORY,
        engine=engine,
        summary=summary,
        outcome=outcome,
        data={
            "profile": category,
            "ok": True,
            "listed": list(names),
            "problems": list(problems),
            "remarks": list(notes),
            **data,
        },
    )


def _judge(category: str, names: tuple[str, ...]) -> tuple[list[str], list[str]]:
    weakness = CATEGORIES[category].weakness
    problems = [f"weak {n} ({why})" for n in names if (why := weakness(n))]
    unknown = [n for n in names if weakness(n) is None]
    return problems, [f"not known: {', '.join(unknown)}"] if unknown else []


def list_evidence(engine: str, category: str, names: tuple[str, ...]) -> Evidence:
    data: dict[str, JsonValue] = {"listed_kex": list(names)} if category == "kex" else {}
    return _evidence(engine, category, names, _judge(category, names), data)


def host_key_evidence(
    engine: str,
    names: tuple[str, ...],
    keys: list[tuple[str, HostKey | None]],
    not_asked: list[str],
) -> Evidence:
    """``keys``: for each kind of key asked for, the key the server proved it holds.

    ``not_asked``: the kinds that this client cannot ask for, so the server may well
    hold such a key.
    """
    problems, notes = _judge("host-key", names)
    held = [k for _, k in keys if k is not None]
    problems += [
        f"weak {key_name(k)} key (at least {ssh_algorithms.MIN_RSA_BITS} bits needed)"
        for k in held
        if k.bits is not None and k.bits < ssh_algorithms.MIN_RSA_BITS
    ]
    missing = [asked for asked, k in keys if k is None]
    if missing:
        notes.append(f"key not received: {', '.join(missing)}")
    if not_asked:
        notes.append(f"key not checked, this ssh cannot ask for {', '.join(not_asked)}")
    shown: list[JsonValue] = [
        {"name": key_name(k), "type": k.type, "bits": k.bits, "held": True} for k in held
    ]
    shown += [{"name": f"{asked} (not received)", "held": False} for asked in missing]
    shown += [{"name": f"{kind} (not checked)", "held": False} for kind in not_asked]
    ev = _evidence(engine, "host-key", names, (problems, notes), {"host_keys": shown})
    if not held:
        return ev
    keys_held = ", ".join(key_name(k) for k in held)
    return ev.model_copy(update={"summary": f"{ev.summary}; holds {keys_held}"})


def digests(checks: tuple[Evidence, ...]) -> dict[str, str]:
    """Category -> stable line, for ground truth."""
    out = {}
    for ev in checks:
        listed, problems, keys = (ev.data.get(k) for k in ("listed", "problems", "host_keys"))
        names = " ".join(map(str, listed)) if isinstance(listed, list) else ""
        line = f"{ev.outcome.value} {names}"
        if isinstance(keys, list):
            held = [str(k["name"]) for k in keys if isinstance(k, dict) and k["held"]]
            line += f" [{' '.join(held)}]"
        if isinstance(problems, list):
            line += f" weak={len(problems)}"
        out[str(ev.data["profile"])] = line if ev.data["ok"] else "unchecked"
    return out


class SshInventoryPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="ssh-inventory",
        version="0.1.1",
        summary="SSH: which key exchanges, host keys, ciphers and MACs are offered",
        surfaces=frozenset({Surface.SSH}),
        references=(RFC_9142, SP_800_131A),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(CATEGORIES)
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT

    def __init__(self, engine_factory: Callable[[], SshInventoryEngine] = OpenSSHEngine) -> None:
        self._engine_factory = engine_factory

    def run(self, ctx: RunContext) -> Iterator[Result]:
        unknown = sorted(set(ctx.peer_profiles) - CATEGORIES.keys())
        if unknown:
            known = ", ".join(CATEGORIES)
            raise ValueError(f"unknown peer profiles: {', '.join(unknown)} (use {known})")
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        engine = ctx.engine(self._engine_factory)
        ctx.before_connection()
        server = engine.algorithms(host, port, ctx.timeout_s)
        if server is None:
            yield from (
                Evidence(
                    kind=EvidenceKind.ERROR,
                    engine=engine.name,
                    summary=f"{CATEGORIES[c].label}: not checked (no SSH algorithm list)",
                    data={"profile": c, "ok": False},
                )
                for c in ctx.peer_profiles
            )
            return
        checks = [self._check(ctx, engine, (host, port), c, server) for c in ctx.peer_profiles]
        yield from checks
        for ev in checks:
            if ev.outcome is Outcome.FAILED:
                c = CATEGORIES[str(ev.data["profile"])]
                yield Vulnerability(
                    id=c.slug,
                    title=c.title,
                    target=ctx.target,
                    severity=c.severity,
                    evidence=(ev,),
                    references=c.references,
                )

    @staticmethod
    def _check(
        ctx: RunContext,
        engine: SshInventoryEngine,
        address: tuple[str, int],
        category: str,
        server: ServerAlgorithms,
    ) -> Evidence:
        if category != "host-key":
            lists = {"kex": server.kex, "cipher": server.ciphers, "mac": server.macs}
            return list_evidence(engine.name, category, lists[category])
        keys = []
        not_asked = []
        for kind in key_kinds(server.host_keys):
            name = "RSA" if classical.family(kind[0]) is classical.Family.RSA else kind[0]
            if not engine.can_ask_for(kind):
                not_asked.append(name)
                continue
            ctx.before_connection()
            keys.append((name, engine.host_key(*address, kind, ctx.timeout_s)))
        return host_key_evidence(engine.name, server.host_keys, keys, not_asked)
