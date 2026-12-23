"""The loop both adapters share: requests on stdin, answers on stdout.

An adapter only turns bytes into calls of its library. What a request looks
like, how it is timed and how a refusal is written is the same for all of them.
"""

import resource
import sys
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import NoReturn, Protocol

# FIPS 203, table 3: ek, dk, ciphertext.
KEM_SIZES = {"512": (800, 1632, 768), "768": (1184, 2400, 1088), "1024": (1568, 3168, 1568)}
# FIPS 204, table 2, and FIPS 205, table 2: pk, sk, signature.
SIG_SIZES = {"44": (1312, 2560, 2420), "65": (1952, 4032, 3309), "87": (2592, 4896, 4627)}
for _hash in ("SHA2", "SHAKE"):
    SIG_SIZES |= {
        f"{_hash}-128s": (32, 64, 7856),
        f"{_hash}-128f": (32, 64, 17088),
        f"{_hash}-192s": (48, 96, 16224),
        f"{_hash}-192f": (48, 96, 35664),
        f"{_hash}-256s": (64, 128, 29792),
        f"{_hash}-256f": (64, 128, 49856),
    }
MAX_BATCH = 1000  # as in pqlatte.engines.harness

type Answer = tuple[bytes, ...]


class Refused(Exception):
    """Answered as ``err <reason>``."""


class Library(Protocol):
    name: str
    elapsed: int  # of the last call into the library, ns

    def version(self) -> str: ...
    def kem_keygen(self, level: str, seed: bytes) -> Answer: ...
    def kem_encaps(self, level: str, ek: bytes, m: bytes) -> Answer: ...
    def kem_decaps(self, level: str, dk: bytes, c: bytes) -> Answer: ...
    def sig_keygen(self, level: str, seed: bytes) -> Answer: ...
    def sig_sign(self, level: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> Answer: ...
    def sig_verify(self, level: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> Answer: ...


def need(data: bytes, size: int, what: str) -> None:
    if len(data) != size:
        raise Refused(f"{what} length")


def sizes(table: dict[str, tuple[int, int, int]], level: str) -> tuple[int, int, int]:
    if level not in table:
        raise Refused("level")
    return table[level]


def _unhex(word: str) -> bytes:
    try:
        return b"" if word == "-" else bytes.fromhex(word)
    except ValueError:
        raise Refused("hex") from None


def answer(lib: Library, mode: str, line: str) -> str:
    op, *args = line.split() or [""]
    if op == "bench":
        return _bench(lib, mode, args)
    if op == "hello" and not args:
        scheme = "ml-kem" if mode == "kem" else "ml-dsa,slh-dsa"
        return f"pqlatte-{mode}-harness/1 scheme={scheme} impl={lib.name}-{lib.version()}"
    try:
        run = _operation(lib, mode, op, args)
        return " ".join(["ok", *(b.hex() for b in run())])
    except Refused as exc:
        return f"err {exc}"


def _operation(lib: Library, mode: str, op: str, args: list[str]) -> Callable[[], Answer]:
    table: dict[str, tuple[Callable[..., Answer], int]] = {
        "kem keygen": (lib.kem_keygen, 2),
        "kem encaps": (lib.kem_encaps, 3),
        "kem decaps": (lib.kem_decaps, 3),
        "sig keygen": (lib.sig_keygen, 2),
        "sig sign": (lib.sig_sign, 5),
        "sig verify": (lib.sig_verify, 5),
    }
    func, count = table.get(f"{mode} {op}", (None, 0))
    if func is None or len(args) != count:
        raise Refused("request")
    return partial(func, args[0], *map(_unhex, args[1:]))


def _cpu_us() -> int:
    used = resource.getrusage(resource.RUSAGE_SELF)
    return round((used.ru_utime + used.ru_stime) * 1e6)


def _peak_kib() -> int:
    """Not ru_maxrss: that one starts at the size of the process that launched us."""
    try:
        status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
    except OSError:
        return 0
    return next((int(x.split()[1]) for x in status.splitlines() if x.startswith("VmHWM:")), 0)


def _bench(lib: Library, mode: str, words: list[str]) -> str:
    count, op, *args = words if len(words) > 1 else ["", ""]
    try:
        if not count.isdigit() or not 1 <= int(count) <= MAX_BATCH:
            raise Refused("count")
        run = _operation(lib, mode, op, args)
        ns = []
        wall, cpu = time.perf_counter_ns(), _cpu_us()
        for _ in range(int(count)):
            run()
            ns.append(lib.elapsed)
        cpu_us = _cpu_us() - cpu
        wall_us = (time.perf_counter_ns() - wall) // 1000
    except Refused as exc:
        return f"err {exc}"
    return " ".join(map(str, ["ok", cpu_us, wall_us, _peak_kib(), *ns]))


def die(who: str, why: str) -> NoReturn:
    print(f"pqlatte {who} adapter: {why}", file=sys.stderr)
    raise SystemExit(2)


def serve(who: str, argv: list[str], load: Callable[[str | None], Library]) -> None:
    if len(argv) not in {1, 2} or argv[0] not in {"kem", "sig"}:
        die(who, f"usage: python -m pqlatte.adapters.{who} kem|sig [path/to/library.so]")
    lib = load(argv[1] if len(argv) == 2 else None)
    for line in sys.stdin:
        print(answer(lib, argv[0], line), flush=True)
