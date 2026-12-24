"""Harness for OpenSSL 3.5 and later: ML-KEM, ML-DSA and SLH-DSA through EVP.

    python -m pqlatte.adapters.openssl kem|sig [path/to/libcrypto.so.3]

Speaks pqlatte-kem-harness/1 or pqlatte-sig-harness/1 (pqlatte.engines). The
library is the path given, else $PQLATTE_LIBCRYPTO, else the system's libcrypto.
It runs with OpenSSL's built-in default provider: a provider module that a
program loads by its configuration is other code, and is not tested here.

EVP takes the length of everything, so a refused wrong length is the library's
own answer. The exception is an empty seed: OpenSSL reads it as "no seed given"
and draws a random key, so the adapter refuses it. Randomness goes in as the
parameters OpenSSL has for known-answer tests ("seed", "ikme", "test-entropy").

``bench`` times the operation alone, not the parsing of the key before it, and
includes the cost of a ctypes call.
"""

import ctypes
import ctypes.util
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager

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

_PTR = ctypes.c_void_p
_SIZE = ctypes.c_size_t
_INT = ctypes.c_int
_STR = ctypes.c_char_p
_OUT = ctypes.POINTER(_SIZE)
_REF = ctypes.POINTER(_PTR)

PUBLIC, KEYPAIR = 0x86, 0x87  # EVP_PKEY_PUBLIC_KEY, EVP_PKEY_KEYPAIR
_INTEGER, _OCTETS = 1, 5  # OSSL_PARAM types
_VERSION_STRING = 6  # OPENSSL_VERSION_STRING: "3.5.10"


class Param(ctypes.Structure):
    """OSSL_PARAM"""

    _fields_ = (
        ("key", _STR),
        ("type", ctypes.c_uint),
        ("data", _PTR),
        ("size", _SIZE),
        ("returned", _SIZE),
    )


_PARAMS = ctypes.POINTER(Param)
_SIGNATURES: dict[str, tuple[type | None, list[type]]] = {
    "OpenSSL_version": (_STR, [_INT]),
    "ERR_clear_error": (None, []),
    "EVP_PKEY_CTX_new_from_name": (_PTR, [_PTR, _STR, _STR]),
    "EVP_PKEY_CTX_new_from_pkey": (_PTR, [_PTR, _PTR, _STR]),
    "EVP_PKEY_CTX_free": (None, [_PTR]),
    "EVP_PKEY_free": (None, [_PTR]),
    "EVP_PKEY_fromdata_init": (_INT, [_PTR]),
    "EVP_PKEY_fromdata": (_INT, [_PTR, _REF, _INT, _PARAMS]),
    "EVP_PKEY_keygen_init": (_INT, [_PTR]),
    "EVP_PKEY_CTX_set_params": (_INT, [_PTR, _PARAMS]),
    "EVP_PKEY_generate": (_INT, [_PTR, _REF]),
    "EVP_PKEY_get_octet_string_param": (_INT, [_PTR, _STR, _PTR, _SIZE, _OUT]),
    "EVP_PKEY_encapsulate_init": (_INT, [_PTR, _PARAMS]),
    "EVP_PKEY_encapsulate": (_INT, [_PTR, _PTR, _OUT, _PTR, _OUT]),
    "EVP_PKEY_decapsulate_init": (_INT, [_PTR, _PARAMS]),
    "EVP_PKEY_decapsulate": (_INT, [_PTR, _PTR, _OUT, _PTR, _SIZE]),
    "EVP_SIGNATURE_fetch": (_PTR, [_PTR, _STR, _STR]),
    "EVP_PKEY_sign_message_init": (_INT, [_PTR, _PTR, _PARAMS]),
    "EVP_PKEY_sign": (_INT, [_PTR, _PTR, _OUT, _PTR, _SIZE]),
    "EVP_PKEY_verify_message_init": (_INT, [_PTR, _PTR, _PARAMS]),
    "EVP_PKEY_verify": (_INT, [_PTR, _PTR, _SIZE, _PTR, _SIZE]),
}


def params(**values: bytes | int) -> ctypes.Array[Param]:
    """An OSSL_PARAM array. Underscores in the names stand for OpenSSL's hyphens."""
    out = (Param * (len(values) + 1))()  # the last one stays zero: end of the array
    for slot, (key, value) in zip(out, values.items(), strict=False):
        slot.key = key.replace("_", "-").encode()
        data: ctypes.Array[ctypes.c_char] | ctypes.c_int
        if isinstance(value, int):
            slot.type, data = _INTEGER, _INT(value)
        else:
            slot.type, data = _OCTETS, ctypes.create_string_buffer(value, len(value) or 1)
        slot.data = ctypes.cast(ctypes.pointer(data), _PTR)  # keeps ``data`` alive
        slot.size = ctypes.sizeof(data) if isinstance(value, int) else len(value)
    return out


class OpenSSL:
    name = "openssl"

    def __init__(self, lib: ctypes.CDLL) -> None:
        self._lib = lib
        self._algorithms: dict[str, int] = {}
        self.elapsed = 0

    def _call(self, name: str, *args: object) -> object:
        try:
            func = getattr(self._lib, name)
        except AttributeError:
            raise Refused("unsupported") from None  # before OpenSSL 3.4
        func.restype, func.argtypes = _SIGNATURES[name]
        start = time.perf_counter_ns()
        result = func(*args)
        self.elapsed = time.perf_counter_ns() - start
        return result

    def _ok(self, name: str, *args: object) -> None:
        # Errors queue up inside the library, and nobody reads them here.
        if self._call(name, *args) != 1:
            self._call("ERR_clear_error")
            raise Refused(name.lower())

    def version(self) -> str:
        version = self._call("OpenSSL_version", _VERSION_STRING)
        return version.decode() if isinstance(version, bytes) else "unknown"

    @contextmanager
    def _context(self, name: str, *args: object) -> Iterator[object]:
        ctx = self._call(name, None, *args, None)
        if ctx is None:
            self._call("ERR_clear_error")
            raise Refused("unsupported")
        try:
            yield ctx
        finally:
            took = self.elapsed
            self._call("EVP_PKEY_CTX_free", ctx)
            self.elapsed = took

    @contextmanager
    def _made(self, key: _PTR) -> Iterator[_PTR]:
        try:
            yield key
        finally:
            took = self.elapsed
            self._call("EVP_PKEY_free", key)
            self.elapsed = took

    @contextmanager
    def _key(self, algorithm: str, **parts: bytes) -> Iterator[object]:
        """A context for one operation with a key given as bytes."""
        key = _PTR()
        with self._context("EVP_PKEY_CTX_new_from_name", algorithm.encode()) as ctx:
            self._ok("EVP_PKEY_fromdata_init", ctx)
            kind = KEYPAIR if "priv" in parts else PUBLIC
            self._ok("EVP_PKEY_fromdata", ctx, ctypes.byref(key), kind, params(**parts))
        with self._made(key), self._context("EVP_PKEY_CTX_new_from_pkey", key) as ctx:
            yield ctx

    def _keygen(self, algorithm: str, seed: bytes, *lengths: int) -> Answer:
        if not seed:  # OpenSSL would take it for "no seed" and draw a random key
            raise Refused("seed length")
        key = _PTR()
        with self._context("EVP_PKEY_CTX_new_from_name", algorithm.encode()) as ctx:
            self._ok("EVP_PKEY_keygen_init", ctx)
            self._ok("EVP_PKEY_CTX_set_params", ctx, params(seed=seed))
            self._ok("EVP_PKEY_generate", ctx, ctypes.byref(key))
        took = self.elapsed
        with self._made(key):
            out = []
            for name, size in zip((b"pub", b"priv"), lengths, strict=True):
                buffer, got = ctypes.create_string_buffer(size), _SIZE(0)
                where = (key, name, buffer, size, ctypes.byref(got))
                self._ok("EVP_PKEY_get_octet_string_param", *where)
                out.append(buffer.raw[: got.value])
        self.elapsed = took
        return tuple(out)

    def kem_keygen(self, level: str, seed: bytes) -> Answer:
        ek_size, dk_size, _ = sizes(KEM_SIZES, level)
        return self._keygen(f"ML-KEM-{level}", seed, ek_size, dk_size)

    def kem_encaps(self, level: str, ek: bytes, m: bytes) -> Answer:
        _, _, c_size = sizes(KEM_SIZES, level)
        c, k = (ctypes.create_string_buffer(n) for n in (c_size, 32))
        c_len, k_len = _SIZE(c_size), _SIZE(32)
        with self._key(f"ML-KEM-{level}", pub=ek) as ctx:
            self._ok("EVP_PKEY_encapsulate_init", ctx, params(ikme=m))
            out = (c, ctypes.byref(c_len), k, ctypes.byref(k_len))
            self._ok("EVP_PKEY_encapsulate", ctx, *out)
        return c.raw[: c_len.value], k.raw[: k_len.value]

    def kem_decaps(self, level: str, dk: bytes, c: bytes) -> Answer:
        sizes(KEM_SIZES, level)
        k, k_len = ctypes.create_string_buffer(32), _SIZE(32)
        with self._key(f"ML-KEM-{level}", priv=dk) as ctx:
            self._ok("EVP_PKEY_decapsulate_init", ctx, None)
            self._ok("EVP_PKEY_decapsulate", ctx, k, ctypes.byref(k_len), c, len(c))
        return (k.raw[: k_len.value],)

    @staticmethod
    def _signature(level: str) -> str:
        return f"SLH-DSA-{level}" if "-" in level else f"ML-DSA-{level}"

    def _algorithm(self, name: str) -> int:
        if name not in self._algorithms:
            found = self._call("EVP_SIGNATURE_fetch", None, name.encode(), None)
            if not isinstance(found, int):
                raise Refused("unsupported")
            self._algorithms[name] = found
        return self._algorithms[name]

    def sig_keygen(self, level: str, seed: bytes) -> Answer:
        pk_size, sk_size, _ = sizes(SIG_SIZES, level)
        return self._keygen(self._signature(level), seed, pk_size, sk_size)

    def sig_sign(self, level: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> Answer:
        _, sk_size, sig_size = sizes(SIG_SIZES, level)
        name = self._signature(level)
        slh = "-" in level
        if rnd or not slh:
            need(rnd, sk_size // 4 if slh else 32, "randomness")
            how = params(context_string=ctx, test_entropy=rnd)
        else:
            how = params(context_string=ctx, deterministic=1)
        out, size = ctypes.create_string_buffer(sig_size), _SIZE(sig_size)
        with self._key(name, priv=sk) as op:
            self._ok("EVP_PKEY_sign_message_init", op, self._algorithm(name), how)
            self._ok("EVP_PKEY_sign", op, out, ctypes.byref(size), msg, len(msg))
        return (out.raw[: size.value],)

    def sig_verify(self, level: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> Answer:
        sizes(SIG_SIZES, level)
        name = self._signature(level)
        with self._key(name, pub=pk) as op:
            how = params(context_string=ctx)
            self._ok("EVP_PKEY_verify_message_init", op, self._algorithm(name), how)
            valid = self._call("EVP_PKEY_verify", op, sig, len(sig), msg, len(msg)) == 1
            took = self.elapsed
            self._call("ERR_clear_error")
            self.elapsed = took
        return (b"\1" if valid else b"\0",)


def load(path: str | None) -> OpenSSL:
    name = path or os.environ.get("PQLATTE_LIBCRYPTO") or ctypes.util.find_library("crypto")
    if name is None:
        die("openssl", "libcrypto not found, pass its path or set PQLATTE_LIBCRYPTO")
    try:
        return OpenSSL(ctypes.CDLL(name))
    except OSError as exc:
        die("openssl", str(exc))


def main(argv: list[str]) -> None:
    serve("openssl", argv, load)


if __name__ == "__main__":
    main(sys.argv[1:])
