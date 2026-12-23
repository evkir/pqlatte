"""Client for KEM harnesses: one small program per library under test.

A harness wraps one KEM implementation and answers a line protocol on
stdin/stdout, so every check in PQLatte runs unchanged against any library
for which a ~50-line harness exists (C, Rust, Go, ...). All byte strings are
lowercase hex.

    > hello
    < pqlatte-kem-harness/1 scheme=<ml-kem|kyber-r3> impl=<name>
    > keygen <level> <seed>            seed: 64 bytes (d || z for ML-KEM)
    < ok <ek> <dk>
    > encaps <level> <ek> <m>          m: 32 bytes of encapsulation randomness
    < ok <c> <k>
    > decaps <level> <dk> <c>
    < ok <k>
    < err <reason>                     any request may fail this way

``bench`` is described in pqlatte.engines.harness.

The harness is started without a shell; the caller passes its argv (for
example ``docker run --rm -i <image>``). Each answer must arrive within the
timeout, or the harness is killed.
"""

import re
from dataclasses import dataclass

from pqlatte.engines.harness import HarnessError, HarnessRefused, LineHarness
from pqlatte.fo import Scheme

__all__ = ["PROTOCOL", "HarnessError", "HarnessRefused", "Hello", "KemHarness"]

PROTOCOL = "pqlatte-kem-harness/1"
_HELLO = re.compile(rf"^{re.escape(PROTOCOL)} scheme=(?P<scheme>\S+) impl=(?P<impl>\S+)$")


@dataclass(frozen=True)
class Hello:
    scheme: Scheme
    impl: str


class KemHarness(LineHarness):
    def hello(self) -> Hello:
        self.send("hello")
        line = self.readline()
        m = _HELLO.fullmatch(line)
        if m is None:
            raise HarnessError(f"not a {PROTOCOL} harness: {line[:80]!r}")
        try:
            scheme = Scheme(m["scheme"])
        except ValueError:
            raise HarnessError(f"unknown scheme {m['scheme']!r}") from None
        return Hello(scheme=scheme, impl=m["impl"])

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        ek, dk = self.hex_fields("keygen", self.request("keygen", str(level), seed.hex()), 2)
        return ek, dk

    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        c, k = self.hex_fields("encaps", self.request("encaps", str(level), ek.hex(), m.hex()), 2)
        return c, k

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        (k,) = self.hex_fields("decaps", self.request("decaps", str(level), dk.hex(), c.hex()), 1)
        return k
