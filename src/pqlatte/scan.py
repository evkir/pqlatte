"""Run attack packs against targets and collect a Report.

``run_scan`` is where the scope is enforced. It decides on every target and
pack first and connects only if nothing was refused, so a scan with one
unauthorized target does not half run.
"""

from collections.abc import Collection, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime

from pqlatte import __version__, targets
from pqlatte.audit import AuditLog
from pqlatte.limits import RateLimiter
from pqlatte.packs import AttackPack, RunContext
from pqlatte.report import PackRun, Report, Reproduction, ScopeRef, Skipped, classical_uses
from pqlatte.scope import LoadedScope, Lookup, Resolver, Scope, ScopeError, resolve


@dataclass(frozen=True)
class Plan:
    """What a scan would do: decided without connecting to any target."""

    runs: tuple[tuple[str, str], ...]  # (target, pack)
    skipped: tuple[Skipped, ...]
    refused: tuple[Skipped, ...]
    # Target -> the addresses the scope check looked at. Missing if the check
    # did not depend on them.
    addresses: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def require_authorized(self) -> None:
        if self.refused:
            reasons = dict.fromkeys(f"{r.target}: {r.reason}" for r in self.refused)
            raise ScopeError("not authorized: " + "; ".join(reasons))


def _refusal(
    cls: type[AttackPack], target: str, scope: Scope | None, resolver: Resolver
) -> str | None:
    if targets.is_harness(target):
        return None  # a local program, no network target to authorize
    if scope is None:
        return "network targets need a scope file"
    read = targets.client_bind if targets.is_client(target) else targets.parse_target
    try:
        host, port = read(target, cls.default_port or 0)
    except ValueError as exc:
        return str(exc)
    if not port:
        return f"pack {cls.info.name} has no default port, name one"
    return scope.refusal(host, port, cls.activity_on(target), resolver)


def plan_scan(  # noqa: PLR0913 - the scan's options
    names: Sequence[str],
    packs: Mapping[str, type[AttackPack]],
    scope: Scope | None,
    explicit: bool = True,
    resolver: Resolver = resolve,
    *,
    only: Mapping[str, Collection[str]] | None = None,
) -> Plan:
    """Check every target and pack against the scope.

    ``explicit``: the caller chose these packs, so each one that is not
    allowed is a refusal. Otherwise a pack is only skipped, unless nothing
    at all is allowed on that target.

    ``only``: target -> the packs wanted there, for callers that do not want
    every pack on every target.
    """
    runs: list[tuple[str, str]] = []
    skipped: list[Skipped] = []
    refused: list[Skipped] = []
    lookup = Lookup(resolver)
    addresses: dict[str, tuple[str, ...]] = {}
    for target in names:
        denied = []
        allowed = []
        for name in sorted(packs):
            if not packs[name].accepts(target):
                continue
            if only is not None and name not in only[target]:
                continue
            reason = _refusal(packs[name], target, scope, lookup)
            if reason is None:
                allowed.append((target, name))
            else:
                denied.append(Skipped(pack=name, target=target, reason=reason))
        runs += allowed
        if allowed and not targets.is_harness(target) and not targets.is_client(target):
            found = lookup.seen(targets.parse_target(target, 0)[0])
            if found:
                addresses[target] = found
        (refused if explicit or not allowed else skipped).extend(denied)
    return Plan(tuple(runs), tuple(skipped), tuple(refused), addresses)


def run_pack(  # noqa: PLR0913, PLR0917 - what to run and how
    cls: type[AttackPack],
    target: str,
    peers: Sequence[str] | None,
    timeout_s: float,
    limiter: RateLimiter | None = None,
    addresses: tuple[str, ...] = (),
) -> PackRun:
    """One pack against one target, without a scope check: use run_scan for that.

    Any exception becomes the run's error.
    """
    info = cls.info
    try:
        ctx = RunContext(
            target=target,
            peer_profiles=tuple(peers) if peers else cls.default_profiles,
            timeout_s=timeout_s,
            limiter=limiter,
            addresses=addresses,
        )
        return PackRun.from_results(info.name, info.version, target, cls().run(ctx))
    except Exception as exc:  # noqa: BLE001 - one broken pack must not stop the scan
        return PackRun.failed(info.name, info.version, target, f"{type(exc).__name__}: {exc}")


def _run_logged(  # noqa: PLR0913, PLR0917 - run_pack plus the log
    cls: type[AttackPack],
    target: str,
    peers: Sequence[str] | None,
    timeout_s: float,
    limiter: RateLimiter,
    log: AuditLog,
    addresses: tuple[str, ...],
) -> PackRun:
    ids = {"target": target, "pack": cls.info.name}
    pinned = {"addresses": addresses} if addresses else {}
    log.write(
        "run_started",
        **ids,
        pack_version=cls.info.version,
        activity=cls.activity_on(target).value,
        **pinned,
    )
    before = limiter.count
    run = run_pack(cls, target, peers, timeout_s, limiter, addresses)
    log.write("run_finished", **ids, connections=limiter.count - before, error=run.error)
    return run


def run_scan(  # noqa: PLR0913 - the scan's options
    names: Sequence[str],
    packs: Mapping[str, type[AttackPack]],
    peers: Sequence[str] | None = None,
    timeout_s: float = 10.0,
    *,
    scope: LoadedScope | None = None,
    explicit: bool = True,
    resolver: Resolver = resolve,
    only: Mapping[str, Collection[str]] | None = None,
) -> Report:
    """Run the packs the scope allows. Raises ScopeError before any connection.

    With a scope, its audit log records the scan, refused ones included. With
    ``only`` (see plan_scan) the report has no command to repeat it, because no
    single one would run the same packs.
    """
    started = datetime.now(UTC)
    with AuditLog(scope.audit_path) if scope else nullcontext() as log:
        if scope and log:
            log.write(
                "scan_requested",
                tool_version=__version__,
                scope=scope.scope.name,
                scope_file=str(scope.path.resolve()),
                scope_sha256=scope.sha256,
                targets=list(names),
                packs=sorted(packs),
            )
        plan = plan_scan(
            names, packs, scope.scope if scope else None, explicit, resolver, only=only
        )
        if log:
            for event, items in (("refused", plan.refused), ("skipped", plan.skipped)):
                for item in items:
                    log.write(event, **item.model_dump())
        plan.require_authorized()

        if scope and log:
            limiter = RateLimiter(scope.scope.connections_per_minute)
            runs = [
                _run_logged(
                    packs[name],
                    target,
                    peers,
                    timeout_s,
                    limiter,
                    log,
                    plan.addresses.get(target, ()),
                )
                for target, name in plan.runs
            ]
            log.write("scan_finished", runs=len(runs), connections=limiter.count)
        else:
            runs = [run_pack(packs[name], target, peers, timeout_s) for target, name in plan.runs]
    ref = ScopeRef(name=scope.scope.name, sha256=scope.sha256) if scope else None
    return Report(
        started_at=started,
        scope=ref,
        reproduction=Reproduction(
            targets=tuple(names),
            packs=tuple(packs) if explicit else (),
            peers=tuple(peers or ()),
            timeout_s=timeout_s,
        )
        if only is None
        else None,
        runs=tuple(runs),
        skipped=plan.skipped,
        classical=classical_uses(runs),
    )
