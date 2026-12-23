"""Harness for liboqs: ML-KEM, ML-DSA and SLH-DSA through its C API, without a compiler.

    python -m pqlatte.adapters.liboqs kem|sig [path/to/liboqs.so]

Speaks pqlatte-kem-harness/1 or pqlatte-sig-harness/1 (pqlatte.engines). The
library is the path given, else $PQLATTE_LIBOQS, else the system's liboqs.

liboqs takes keys and ciphertexts as bare pointers, without a length. This
adapter checks those lengths, because passing a short buffer would read past
its end: a refused wrong length says nothing about liboqs itself. Lengths of
signatures, messages and contexts do reach the library.

Seeds and signing randomness are fed in as the library's random source, which
is how a deterministic answer is obtained from a randomized API.

``bench`` times the C call as Python makes it. That adds the cost of a ctypes
call, and for key generation and signing also of the random source here: about a
microsecond each, which matters for ML-KEM and not for SLH-DSA.
"""

import ctypes
import ctypes.util
import os
import resource
import sys
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import NoReturn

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
_RANDOM = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)
_PTR = ctypes.c_void_p
_SIZE = ctypes.c_size_t
_SIGNATURES: dict[str, tuple[type | None, list[type]]] = {
    "OQS_init": (None, []),
    "OQS_version": (ctypes.c_char_p, []),
    "OQS_randombytes_custom_algorithm": (None, [_RANDOM]),
    "OQS_KEM_new": (_PTR, [ctypes.c_char_p]),
    "OQS_KEM_keypair_derand": (ctypes.c_int, [_PTR] * 4),
    "OQS_KEM_encaps_derand": (ctypes.c_int, [_PTR] * 5),
    "OQS_KEM_decaps": (ctypes.c_int, [_PTR] * 4),
    "OQS_SIG_new": (_PTR, [ctypes.c_char_p]),
    "OQS_SIG_keypair": (ctypes.c_int, [_PTR] * 3),
    "OQS_SIG_sign_with_ctx_str": (
        ctypes.c_int,
        [_PTR, _PTR, ctypes.POINTER(_SIZE), _PTR, _SIZE, _PTR, _SIZE, _PTR],
    ),
    "OQS_SIG_verify_with_ctx_str": (
        ctypes.c_int,
        [_PTR, _PTR, _SIZE, _PTR, _SIZE, _PTR, _SIZE, _PTR],
    ),
}


class Refused(Exception):
    """Answered as ``err <reason>``."""


def _need(data: bytes, size: int, what: str) -> None:
    if len(data) != size:
        raise Refused(f"{what} length")


class Liboqs:
    def __init__(self, lib: ctypes.CDLL) -> None:
        self._lib = lib
        self._handles: dict[tuple[str, str], int] = {}
        self._pool = b""
        self._short = False
        self.elapsed = 0  # of the last call into the library, ns
        self._callback = _RANDOM(self._random)  # kept alive: the library holds the pointer
        self._call("OQS_init")

    def _call(self, name: str, *args: object) -> object:
        try:
            func = getattr(self._lib, name)
        except AttributeError:
            raise Refused("unsupported") from None  # an older liboqs
        func.restype, func.argtypes = _SIGNATURES[name]
        start = time.perf_counter_ns()
        result = func(*args)
        self.elapsed = time.perf_counter_ns() - start
        return result

    def _ok(self, name: str, *args: object) -> None:
        if self._call(name, *args) != 0:
            raise Refused(name.lower())

    def _random(self, out: int, size: int) -> None:
        """The library's random source: the caller's bytes, once, in order."""
        head, self._pool = self._pool[:size], self._pool[size:]
        if len(head) < size:
            self._short = True
        ctypes.memmove(out, head.ljust(size, b"\0"), size)

    def _with_random(self, data: bytes, name: str, *args: object) -> None:
        self._pool, self._short = data, False
        self._call("OQS_randombytes_custom_algorithm", self._callback)
        self._ok(name, *args)
        if self._short or self._pool:
            raise Refused("randomness: the library did not draw exactly what was given")

    def _handle(self, kind: str, name: str) -> int:
        key = (kind, name)
        if key not in self._handles:
            handle = self._call(f"OQS_{kind}_new", name.encode())
            if not isinstance(handle, int):  # NULL: unknown name or not in this build
                raise Refused("unsupported")
            self._handles[key] = handle
        return self._handles[key]

    def version(self) -> str:
        version = self._call("OQS_version")
        return version.decode() if isinstance(version, bytes) else "unknown"

    def _sizes(self, table: dict[str, tuple[int, int, int]], level: str) -> tuple[int, int, int]:
        if level not in table:
            raise Refused("level")
        return table[level]

    def _signature(self, level: str) -> int:
        slh = "-" in level
        name = f"SLH_DSA_PURE_{level.upper().replace('-', '_')}" if slh else f"ML-DSA-{level}"
        return self._handle("SIG", name)

    def kem_keygen(self, level: str, seed: bytes) -> tuple[bytes, ...]:
        ek_size, dk_size, _ = self._sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        _need(seed, 64, "seed")
        ek, dk = (ctypes.create_string_buffer(n) for n in (ek_size, dk_size))
        self._ok("OQS_KEM_keypair_derand", kem, ek, dk, seed)
        return ek.raw, dk.raw

    def kem_encaps(self, level: str, ek: bytes, m: bytes) -> tuple[bytes, ...]:
        ek_size, _, c_size = self._sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        _need(ek, ek_size, "key")
        _need(m, 32, "randomness")
        c, k = (ctypes.create_string_buffer(n) for n in (c_size, 32))
        self._ok("OQS_KEM_encaps_derand", kem, c, k, ek, m)
        return c.raw, k.raw

    def kem_decaps(self, level: str, dk: bytes, c: bytes) -> tuple[bytes, ...]:
        _, dk_size, c_size = self._sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        _need(dk, dk_size, "key")
        _need(c, c_size, "ciphertext")
        k = ctypes.create_string_buffer(32)
        self._ok("OQS_KEM_decaps", kem, k, c, dk)
        return (k.raw,)

    def sig_keygen(self, level: str, seed: bytes) -> tuple[bytes, ...]:
        pk_size, sk_size, _ = self._sizes(SIG_SIZES, level)
        sig = self._signature(level)
        n = pk_size // 2  # FIPS 205: PK.seed and PK.root
        _need(seed, 3 * n if "-" in level else 32, "seed")
        pk, sk = (ctypes.create_string_buffer(n) for n in (pk_size, sk_size))
        self._with_random(seed, "OQS_SIG_keypair", sig, pk, sk)
        return pk.raw, sk.raw

    def sig_sign(
        self, level: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes
    ) -> tuple[bytes, ...]:
        _, sk_size, sig_size = self._sizes(SIG_SIZES, level)
        sig = self._signature(level)
        _need(sk, sk_size, "key")
        if "-" in level:
            n = sk_size // 4
            rnd = rnd or sk[2 * n : 3 * n]  # deterministic: PK.seed takes its place
            _need(rnd, n, "randomness")
        else:
            _need(rnd, 32, "randomness")
        out, size = ctypes.create_string_buffer(sig_size), _SIZE(0)
        args = (sig, out, ctypes.byref(size), msg, len(msg), ctx, len(ctx), sk)
        self._with_random(rnd, "OQS_SIG_sign_with_ctx_str", *args)
        return (out.raw[: size.value],)

    def sig_verify(
        self, level: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes
    ) -> tuple[bytes, ...]:
        pk_size, _, _ = self._sizes(SIG_SIZES, level)
        alg = self._signature(level)
        _need(pk, pk_size, "key")
        status = self._call(
            "OQS_SIG_verify_with_ctx_str", alg, msg, len(msg), sig, len(sig), ctx, len(ctx), pk
        )
        return (b"\1" if status == 0 else b"\0",)


def _unhex(word: str) -> bytes:
    try:
        return b"" if word == "-" else bytes.fromhex(word)
    except ValueError:
        raise Refused("hex") from None


def answer(oqs: Liboqs, mode: str, line: str) -> str:
    op, *args = line.split() or [""]
    if op == "bench":
        return _bench(oqs, mode, args)
    if op == "hello" and not args:
        scheme = "ml-kem" if mode == "kem" else "ml-dsa,slh-dsa"
        return f"pqlatte-{mode}-harness/1 scheme={scheme} impl=liboqs-{oqs.version()}"
    try:
        run = _operation(oqs, mode, op, args)
        return " ".join(["ok", *(b.hex() for b in run())])
    except Refused as exc:
        return f"err {exc}"


def _operation(oqs: Liboqs, mode: str, op: str, args: list[str]) -> Callable[[], tuple[bytes, ...]]:
    table: dict[str, tuple[Callable[..., tuple[bytes, ...]], int]] = {
        "kem keygen": (oqs.kem_keygen, 2),
        "kem encaps": (oqs.kem_encaps, 3),
        "kem decaps": (oqs.kem_decaps, 3),
        "sig keygen": (oqs.sig_keygen, 2),
        "sig sign": (oqs.sig_sign, 5),
        "sig verify": (oqs.sig_verify, 5),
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


def _bench(oqs: Liboqs, mode: str, words: list[str]) -> str:
    count, op, *args = words if len(words) > 1 else ["", ""]
    try:
        if not count.isdigit() or not 1 <= int(count) <= MAX_BATCH:
            raise Refused("count")
        run = _operation(oqs, mode, op, args)
        ns = []
        wall, cpu = time.perf_counter_ns(), _cpu_us()
        for _ in range(int(count)):
            run()
            ns.append(oqs.elapsed)
        cpu_us = _cpu_us() - cpu
        wall_us = (time.perf_counter_ns() - wall) // 1000
    except Refused as exc:
        return f"err {exc}"
    return " ".join(map(str, ["ok", cpu_us, wall_us, _peak_kib(), *ns]))


def _die(why: str) -> NoReturn:
    print(f"pqlatte liboqs adapter: {why}", file=sys.stderr)
    raise SystemExit(2)


def load(path: str | None) -> Liboqs:
    name = path or os.environ.get("PQLATTE_LIBOQS") or ctypes.util.find_library("oqs")
    if name is None:
        _die("liboqs not found, pass its path or set PQLATTE_LIBOQS")
    try:
        return Liboqs(ctypes.CDLL(name))
    except OSError as exc:
        _die(str(exc))


def main(argv: list[str]) -> None:
    if len(argv) not in {1, 2} or argv[0] not in {"kem", "sig"}:
        _die("usage: python -m pqlatte.adapters.liboqs kem|sig [path/to/liboqs.so]")
    oqs = load(argv[1] if len(argv) == 2 else None)
    for line in sys.stdin:
        print(answer(oqs, argv[0], line), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
