"""Benchmarks of KEM and signature libraries behind a harness.

For every parameter set: how long each operation takes, how much of that was
CPU time, how much memory the harness needed and how large keys, ciphertexts
and signatures are. The harness times itself (``bench`` in
pqlatte.engines.harness).

An operation runs in batches, each with an input of its own where the time
depends on it: signing with ML-DSA repeats until a candidate fits, so one
message would measure luck. A batch counts once, with its median. From the
batches come the median, its 95% confidence interval and the 95th percentile.
The interval needs no assumption about the distribution (order statistics), but
it covers this run only, not another machine, clock speed or load.

The numbers say how fast a library is, not whether it leaks: a timing attack
needs a different experiment.
"""

import hashlib
import math
import platform
import statistics
import time
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import __version__, mldsa, slhdsa, targets
from pqlatte.engines import EngineUnavailable
from pqlatte.engines.harness import MAX_BATCH, HarnessError, HarnessRefused, LineHarness, Timing
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.engines.sig_harness import SigHarness
from pqlatte.formats import Document
from pqlatte.text import visible

KEM_SETS = ("512", "768", "1024")
MIN_BATCHES = 6  # the fewest that give a 95% interval
MAX_BATCHES = 1000
_BATCH_NS = 1_000_000  # aim at 1 ms per batch
_POOL = 4  # different keys, and different inputs for decapsulation and verification
_MESSAGE = 32  # bytes


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Stats(_Model):
    """Nanoseconds per operation."""

    mean: float = Field(description="Of every single operation.")
    median: float
    low: float | None = Field(description="Lower end of the median's 95% confidence interval.")
    high: float | None = Field(description="Upper end of it. Null: too few batches.")
    p95: float
    minimum: int


class Operation(_Model):
    """One operation of one parameter set."""

    name: str
    stats: Stats
    batches: int
    batch_size: int
    cpu_percent: float | None = Field(description="Null: too short to tell.")


class SetResult(_Model):
    """One parameter set of one library."""

    target: str
    impl: str = Field(description="What the harness calls its library.")
    name: str = Field(description="The parameter set, such as ML-KEM-768.")
    operations: tuple[Operation, ...] = ()
    sizes: dict[str, int] = Field(default_factory=dict, description="In bytes.")
    peak_kib: int | None = Field(
        default=None, description="Resident memory of the whole harness process."
    )
    note: str | None = Field(default=None, description="Why something was not measured.")


class Benchmark(Document):
    """What `pqlatte bench --format json` writes."""

    tool_version: str = Field(default=__version__, description="Release that wrote the file.")
    started_at: datetime
    seconds: float = Field(description="Spent on each operation.")
    cpu: str
    system: str
    results: tuple[SetResult, ...]


def summarize(batches: Sequence[Sequence[int]]) -> Stats:
    x = sorted(statistics.median(b) for b in batches)
    n = len(x)
    # The median is outside [x[k], x[-1-k]] if at most k of n samples fall on one
    # side of it, each with probability 1/2.
    k, tail = -1, 1
    while tail * 2 <= 0.05 * 2**n:
        k += 1
        tail += math.comb(n, k + 1)
    return Stats(
        mean=statistics.fmean(ns for b in batches for ns in b),
        median=statistics.median(x),
        low=x[k] if k >= 0 else None,
        high=x[-1 - k] if k >= 0 else None,
        p95=x[math.ceil(0.95 * n) - 1],
        minimum=min(map(min, batches)),
    )


def _bytes(n: int, *label: object) -> bytes:
    """Input that looks random and is the same in every run."""
    return hashlib.shake_256("/".join(map(str, label)).encode()).digest(n)


def _measure(
    h: LineHarness, name: str, request: Callable[[int], tuple[str, ...]], seconds: float
) -> tuple[Operation, int]:
    """``request(i)`` gives the words of the i-th batch. Also returns the peak memory."""
    first = h.bench(1, name, *request(0))  # cold, only to size the batches
    size = min(MAX_BATCH // 10, max(1, _BATCH_NS // max(1, first.ns[0])))
    batches: list[Timing] = []
    end = time.monotonic() + seconds
    while len(batches) < MIN_BATCHES or (len(batches) < MAX_BATCHES and time.monotonic() < end):
        batches.append(h.bench(size, name, *request(len(batches))))
    wall = sum(b.wall_us for b in batches)
    op = Operation(
        name=name,
        stats=summarize([b.ns for b in batches]),
        batches=len(batches),
        batch_size=size,
        cpu_percent=100 * sum(b.cpu_us for b in batches) / wall if wall >= 1000 else None,
    )
    return op, max(b.peak_kib for b in batches)


Requests = Iterator[tuple[str, Callable[[int], tuple[str, ...]]]]


def _kem_requests(h: KemHarness, level: str, sizes: dict[str, int]) -> Requests:
    yield "keygen", lambda i: (level, _bytes(64, "seed", i).hex())
    keys = [h.keygen(int(level), _bytes(64, "seed", i)) for i in range(_POOL)]
    sizes["public key"] = len(keys[0][0])
    yield (
        "encaps",
        lambda i: (level, keys[i % _POOL][0].hex(), _bytes(32, "m", i).hex()),
    )
    sent = [h.encaps(int(level), ek, _bytes(32, "m", i)) for i, (ek, _) in enumerate(keys)]
    sizes["ciphertext"] = len(sent[0][0])
    for (_, dk), (c, k) in zip(keys, sent, strict=True):
        if h.decaps(int(level), dk, c) != k:
            raise HarnessError("decapsulation gives another key: benchmark is pointless")
    yield (
        "decaps",
        lambda i: (level, keys[i % _POOL][1].hex(), sent[i % _POOL][0].hex()),
    )


def _sig_requests(h: SigHarness, name: str, sizes: dict[str, int]) -> Requests:
    n = slhdsa.SETS.get(name)
    seed_size, rnd_size = (3 * n, n) if n else (32, 32)
    yield "keygen", lambda i: (name, _bytes(seed_size, "seed", i).hex())
    keys = [h.keygen(name, _bytes(seed_size, "seed", i)) for i in range(_POOL)]
    sizes["public key"] = len(keys[0][0])

    def inputs(i: int) -> tuple[bytes, bytes]:
        return _bytes(_MESSAGE, "msg", i), _bytes(rnd_size, "rnd", i)

    def sign(i: int) -> tuple[str, ...]:
        msg, rnd = inputs(i)
        return name, keys[i % _POOL][1].hex(), msg.hex(), "-", rnd.hex()

    yield "sign", sign
    signed = []
    for i, (pk, sk) in enumerate(keys):
        msg, rnd = inputs(i)
        sig = h.sign(name, sk, msg, b"", rnd)
        if not h.verify(name, pk, msg, b"", sig):
            raise HarnessError("own signature refused: benchmark is pointless")
        signed.append((name, pk.hex(), msg.hex(), "-", sig.hex()))
    sizes["signature"] = len(signed[0][4]) // 2
    yield "verify", lambda i: signed[i % _POOL]


def _sets(target: str, timeout_s: float) -> tuple[str, dict[str, str]]:
    """The implementation, and every parameter set it may have with its full name."""
    argv = targets.harness_argv(target)
    if target.startswith(targets.KEM_PREFIX):
        with KemHarness(argv, timeout_s) as kem:
            hello = kem.hello()
        prefix = "ML-KEM" if hello.scheme.value == "ml-kem" else "Kyber"
        return hello.impl, {s: f"{prefix}-{s}" for s in KEM_SETS}
    with SigHarness(argv, timeout_s) as sig:
        found = sig.hello()
    sets: dict[str, str] = {}
    for scheme, names in ((mldsa.SCHEME, map(str, mldsa.LEVELS)), (slhdsa.SCHEME, slhdsa.SETS)):
        if scheme in found.schemes:
            sets |= {s: f"{scheme.upper()}-{s}" for s in names}
    return found.impl, sets


def _bench_set(  # noqa: PLR0913, PLR0917 - what to measure and how
    target: str, impl: str, key: str, name: str, seconds: float, timeout_s: float
) -> SetResult:
    """In a harness of its own, so that the peak memory is this set's."""
    argv = targets.harness_argv(target)
    operations: list[Operation] = []
    sizes: dict[str, int] = {}
    peak, note = 0, None
    is_kem = target.startswith(targets.KEM_PREFIX)
    with (KemHarness if is_kem else SigHarness)(argv, timeout_s) as h:
        h.hello()
        requests = (
            _kem_requests(h, key, sizes)
            if isinstance(h, KemHarness)
            else _sig_requests(h, key, sizes)
        )
        try:
            for op, request in requests:
                measured, seen = _measure(h, op, request, seconds)
                operations.append(measured)
                peak = max(peak, seen)
        except HarnessRefused as exc:
            note = f"harness refused: {exc}"
        except HarnessError as exc:
            note = str(exc)
    return SetResult(
        target=target,
        impl=impl,
        name=name,
        operations=tuple(operations),
        sizes=sizes,
        peak_kib=peak or None,
        note=note,
    )


def cpu_model(path: Path = Path("/proc/cpuinfo")) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    found = (x.partition(":")[2].strip() for x in lines if x.startswith("model name"))
    return next(found, platform.machine() or "unknown")


def run(
    names: Sequence[str],
    sets: Sequence[str] | None = None,
    seconds: float = 1.0,
    timeout_s: float = 60.0,
) -> Benchmark:
    """Raises EngineUnavailable, HarnessError or ValueError if a harness does not start."""
    started = datetime.now(UTC)
    found = [(t, *_sets(t, timeout_s)) for t in names]
    known = {s for _, _, available in found for s in available}
    unknown = sorted(set(sets or ()) - known)
    if unknown:
        raise ValueError(f"no target has parameter set {', '.join(unknown)}")
    # Set by set, so that libraries to compare run close to each other in time.
    order = [s for s in dict.fromkeys(x for _, _, a in found for x in a) if not sets or s in sets]
    results = tuple(
        _bench_set(target, impl, s, available[s], seconds, timeout_s)
        for s in order
        for target, impl, available in found
        if s in available
    )
    return Benchmark(
        started_at=started,
        seconds=seconds,
        cpu=cpu_model(),
        system=f"{platform.system()} {platform.release()} {platform.machine()}",
        results=results,
    )


def _time(ns: float | None) -> str:
    if ns is None:
        return "-"
    for unit, size in (("s", 1e9), ("ms", 1e6)):
        if ns >= size:
            return f"{ns / size:.2f} {unit}"
    return f"{ns / 1e3:.1f} us"


_HEAD = ("set", "library", "operation", "median", "95% interval", "p95", "mean", "cpu")


def _labels(results: Sequence[SetResult]) -> dict[str, str]:
    """Target -> library name, numbered where two targets say the same one."""
    impls = {r.target: r.impl for r in results}
    names = list(impls.values())
    return {
        target: impl if names.count(impl) == 1 else f"{impl} [{i}]"
        for i, (target, impl) in enumerate(impls.items(), 1)
    }


def to_text(b: Benchmark) -> str:
    label = _labels(b.results)
    rows = [_HEAD]
    for r in b.results:
        for op in r.operations:
            s = op.stats
            cpu = "-" if op.cpu_percent is None else f"{op.cpu_percent:.0f}%"
            interval = f"{_time(s.low)} to {_time(s.high)}"
            times = (_time(s.median), interval, _time(s.p95), _time(s.mean))
            rows.append((r.name, label[r.target], op.name, *times, cpu))
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    lines = [f"{b.cpu}, {b.system}, {b.seconds:g} s per operation"]
    lines += [f"{name}: {target}" for target, name in label.items()]
    lines.append("")
    lines += [
        "  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]
    lines.append("")
    for r in b.results:
        facts = [f"{name} {size} B" for name, size in r.sizes.items()]
        facts += [f"harness process peak {r.peak_kib / 1024:.1f} MiB"] if r.peak_kib else []
        facts += [f"not measured: {r.note}"] if r.note else []
        lines.append(f"{r.name}  {label[r.target]}: {', '.join(facts)}")
    return "".join(f"{visible(x)}\n" for x in lines)


__all__ = ["Benchmark", "EngineUnavailable", "HarnessError", "run", "to_text"]
