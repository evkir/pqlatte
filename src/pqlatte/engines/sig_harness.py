"""Client for signature harnesses: one small program per library under test.

The counterpart of pqlatte.engines.kem_harness for ML-DSA and SLH-DSA. All byte
strings are lowercase hex, and an empty one is written ``-``.

    > hello
    < pqlatte-sig-harness/1 scheme=<scheme>[,<scheme>] impl=<name>
                                       scheme: ml-dsa, slh-dsa
    > keygen <set> <seed>
    < ok <pk> <sk>                     sk: any form the harness takes back
    > sign <set> <sk> <msg> <ctx> <rnd>
    < ok <sig>
    > verify <set> <pk> <msg> <ctx> <sig>
    < ok 01                            valid; ``ok 00`` is not valid
    < err unsupported                  the library has no such function or set
    < err <reason>                     refused, for example a wrong length

           set                         seed                       rnd
ml-dsa     44, 65, 87                  32 bytes                   32 bytes, zeros
                                                                  if deterministic
slh-dsa    SHA2-128s ... SHAKE-256f    SK.seed || SK.prf ||       n bytes, empty
                                       PK.seed, n bytes each      if deterministic

``err unsupported`` means "not tested"; any other ``err`` is a refusal of the
input, which is the right answer to a malformed one. ``bench`` is described in
pqlatte.engines.harness.
"""

import re
from dataclasses import dataclass
from typing import Protocol

from pqlatte.engines.harness import HarnessError, HarnessRefused, LineHarness

PROTOCOL = "pqlatte-sig-harness/1"
_HELLO = re.compile(rf"^{re.escape(PROTOCOL)} scheme=(?P<schemes>\S+) impl=(?P<impl>\S+)$")
SCHEMES = frozenset({"ml-dsa", "slh-dsa"})


class HarnessUnsupported(HarnessError):
    """The library behind the harness has no function for this request."""


@dataclass(frozen=True)
class SigHello:
    schemes: frozenset[str]
    impl: str


class SigLibrary(Protocol):
    """What the checks need: a SigHarness, or a stand-in in tests."""

    def keygen(self, name: str, seed: bytes) -> tuple[bytes, bytes]: ...
    def sign(self, name: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes: ...
    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool: ...


def accepts(lib: SigLibrary, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:  # noqa: PLR0913, PLR0917 - verify's arguments
    """Whether the library calls it valid; refusing to look at it is a no."""
    try:
        return lib.verify(name, pk, msg, ctx, sig)
    except HarnessRefused:
        return False


def _word(data: bytes) -> str:
    return data.hex() or "-"


class SigHarness(LineHarness):
    def hello(self) -> SigHello:
        self.send("hello")
        line = self.readline()
        m = _HELLO.fullmatch(line)
        if m is None:
            raise HarnessError(f"not a {PROTOCOL} harness: {line[:80]!r}")
        schemes = frozenset(m["schemes"].split(","))
        if not schemes <= SCHEMES:
            raise HarnessError(f"unknown scheme in {m['schemes']!r}")
        return SigHello(schemes=schemes, impl=m["impl"])

    def _ask(self, op: str, name: str, *args: bytes) -> list[str]:
        try:
            return self.request(op, name, *map(_word, args))
        except HarnessRefused as exc:
            if str(exc) == f"{op}: unsupported":
                raise HarnessUnsupported(str(exc)) from None
            raise

    def keygen(self, name: str, seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = self.hex_fields("keygen", self._ask("keygen", name, seed), 2)
        return pk, sk

    def sign(self, name: str, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        (sig,) = self.hex_fields("sign", self._ask("sign", name, sk, msg, ctx, rnd), 1)
        return sig

    def verify(self, name: str, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        (answer,) = self.hex_fields("verify", self._ask("verify", name, pk, msg, ctx, sig), 1)
        if answer not in {b"\0", b"\1"}:
            raise HarnessError(f"verify: expected 00 or 01, got {answer.hex()[:80]!r}")
        return answer == b"\1"
