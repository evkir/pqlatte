"""Run attack packs against targets and collect a Report."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from pqlatte.packs import AttackPack, RunContext
from pqlatte.report import PackRun, Report


def run_pack(
    cls: type[AttackPack], target: str, peers: Sequence[str] | None, timeout_s: float
) -> PackRun:
    """One pack against one target. Any exception becomes the run's error."""
    info = cls.info
    try:
        ctx = RunContext(
            target=target,
            peer_profiles=tuple(peers) if peers else cls.default_profiles,
            timeout_s=timeout_s,
        )
        return PackRun.from_results(info.name, info.version, target, cls().run(ctx))
    except Exception as exc:  # noqa: BLE001 - one broken pack must not stop the scan
        return PackRun.failed(info.name, info.version, target, f"{type(exc).__name__}: {exc}")


def run_scan(
    targets: Sequence[str],
    packs: Mapping[str, type[AttackPack]],
    peers: Sequence[str] | None = None,
    timeout_s: float = 10.0,
) -> Report:
    started = datetime.now(UTC)
    runs = [
        run_pack(packs[name], target, peers, timeout_s)
        for target in targets
        for name in sorted(packs)
        if packs[name].accepts(target)
    ]
    return Report(started_at=started, runs=tuple(runs))
