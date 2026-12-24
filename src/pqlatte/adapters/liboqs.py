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
import sys
import time

from pqlatte.adapters._serve import (
    KEM_SIZES,
    SIG_SIZES,
    Answer,
    Refused,
    die,
    need,
    serve,
    sizes,
)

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


class Liboqs:
    name = "liboqs"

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

    def _signature(self, level: str) -> int:
        slh = "-" in level
        name = f"SLH_DSA_PURE_{level.upper().replace('-', '_')}" if slh else f"ML-DSA-{level}"
        return self._handle("SIG", name)

    def kem_keygen(self, level: str, seed: bytes) -> Answer:
        ek_size, dk_size, _ = sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        need(seed, 64, "seed")
        ek, dk = (ctypes.create_string_buffer(n) for n in (ek_size, dk_size))
        self._ok("OQS_KEM_keypair_derand", kem, ek, dk, seed)
        return ek.raw, dk.raw

    def kem_encaps(self, level: str, ek: bytes, m: bytes) -> Answer:
        ek_size, _, c_size = sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        need(ek, ek_size, "key")
        need(m, 32, "randomness")
        c, k = (ctypes.create_string_buffer(n) for n in (c_size, 32))
        self._ok("OQS_KEM_encaps_derand", kem, c, k, ek, m)
        return c.raw, k.raw

    def kem_decaps(self, level: str, dk: bytes, c: bytes) -> Answer:
        _, dk_size, c_size = sizes(KEM_SIZES, level)
        kem = self._handle("KEM", f"ML-KEM-{level}")
        need(dk, dk_size, "key")
        need(c, c_size, "ciphertext")
        k = ctypes.create_string_buffer(32)
        self._ok("OQS_KEM_decaps", kem, k, c, dk)
        return (k.raw,)

    def sig_keygen(self, level: str, seed: bytes) -> Answer:
        pk_size, sk_size, _ = sizes(SIG_SIZES, level)
        sig = self._signature(level)
        n = pk_size // 2  # FIPS 205: PK.seed and PK.root
        need(seed, 3 * n if "-" in level else 32, "seed")
        pk, sk = (ctypes.create_string_buffer(n) for n in (pk_size, sk_size))
        self._with_random(seed, "OQS_SIG_keypair", sig, pk, sk)
        return pk.raw, sk.raw

    def sig_sign(self, level: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> Answer:
        _, sk_size, sig_size = sizes(SIG_SIZES, level)
        sig = self._signature(level)
        need(sk, sk_size, "key")
        if "-" in level:
            n = sk_size // 4
            rnd = rnd or sk[2 * n : 3 * n]  # deterministic: PK.seed takes its place
            need(rnd, n, "randomness")
        else:
            need(rnd, 32, "randomness")
        out, size = ctypes.create_string_buffer(sig_size), _SIZE(0)
        args = (sig, out, ctypes.byref(size), msg, len(msg), ctx, len(ctx), sk)
        self._with_random(rnd, "OQS_SIG_sign_with_ctx_str", *args)
        return (out.raw[: size.value],)

    def sig_verify(self, level: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> Answer:
        pk_size, _, _ = sizes(SIG_SIZES, level)
        alg = self._signature(level)
        need(pk, pk_size, "key")
        status = self._call(
            "OQS_SIG_verify_with_ctx_str", alg, msg, len(msg), sig, len(sig), ctx, len(ctx), pk
        )
        return (b"\1" if status == 0 else b"\0",)


def load(path: str | None) -> Liboqs:
    name = path or os.environ.get("PQLATTE_LIBOQS") or ctypes.util.find_library("oqs")
    if name is None:
        die("liboqs", "liboqs not found, pass its path or set PQLATTE_LIBOQS")
    try:
        return Liboqs(ctypes.CDLL(name))
    except OSError as exc:
        die("liboqs", str(exc))


def main(argv: list[str]) -> None:
    serve("liboqs", argv, load)


if __name__ == "__main__":
    main(sys.argv[1:])
