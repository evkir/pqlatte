"""Client for signature harnesses: one small program per library under test.

The counterpart of pqlatte.engines.kem_harness for ML-DSA. All byte strings
are lowercase hex, and an empty one is written ``-``.

    > hello
    < pqlatte-sig-harness/1 scheme=ml-dsa impl=<name>
    > keygen <set> <seed>              set: 44, 65 or 87; seed: 32 bytes
    < ok <pk> <sk>                     sk: any form the harness takes back
    > sign <set> <sk> <msg> <ctx> <rnd>     rnd: 32 bytes, zeros for the
    < ok <sig>                              deterministic variant
    > verify <set> <pk> <msg> <ctx> <sig>
    < ok 01                            valid; ``ok 00`` is not valid
    < err unsupported                  the library has no such function
    < err <reason>                     refused, for example a wrong length

``err unsupported`` means "not tested"; any other ``err`` is a refusal of the
input, which is the right answer to a malformed one.
"""

import re

from pqlatte.engines.harness import HarnessError, HarnessRefused, LineHarness

PROTOCOL = "pqlatte-sig-harness/1"
_HELLO = re.compile(rf"^{re.escape(PROTOCOL)} scheme=ml-dsa impl=(?P<impl>\S+)$")


class HarnessUnsupported(HarnessError):
    """The library behind the harness has no function for this request."""


def _word(data: bytes) -> str:
    return data.hex() or "-"


class SigHarness(LineHarness):
    def hello(self) -> str:
        """The implementation's name."""
        self.send("hello")
        line = self.readline()
        m = _HELLO.fullmatch(line)
        if m is None:
            raise HarnessError(f"not a {PROTOCOL} harness for ml-dsa: {line[:80]!r}")
        return m["impl"]

    def _ask(self, op: str, level: int, *args: bytes) -> list[str]:
        try:
            return self.request(op, str(level), *map(_word, args))
        except HarnessRefused as exc:
            if str(exc) == f"{op}: unsupported":
                raise HarnessUnsupported(str(exc)) from None
            raise

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = self.hex_fields("keygen", self._ask("keygen", level, seed), 2)
        return pk, sk

    def sign(self, level: int, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
        (sig,) = self.hex_fields("sign", self._ask("sign", level, sk, msg, ctx, rnd), 1)
        return sig

    def verify(self, level: int, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
        (answer,) = self.hex_fields("verify", self._ask("verify", level, pk, msg, ctx, sig), 1)
        if answer not in {b"\0", b"\1"}:
            raise HarnessError(f"verify: expected 00 or 01, got {answer.hex()[:80]!r}")
        return answer == b"\1"
