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

The harness is started without a shell; the caller passes its argv (for
example ``docker run --rm -i <image>``). Each answer must arrive within the
timeout, or the harness is killed.
"""

import os
import re
import selectors
import subprocess
from dataclasses import dataclass
from types import TracebackType
from typing import Self

from pqlatte.engines import EngineUnavailable
from pqlatte.fo import Scheme

PROTOCOL = "pqlatte-kem-harness/1"
MAX_LINE = 1 << 16
_HELLO = re.compile(rf"^{re.escape(PROTOCOL)} scheme=(?P<scheme>\S+) impl=(?P<impl>\S+)$")
_HEX = re.compile(r"^(?:[0-9a-f]{2})+$")


class HarnessError(Exception):
    """The harness broke the protocol, timed out, exited or reported an error."""


class HarnessRefused(HarnessError):
    """The harness answered ``err``: it is alive but cannot do this request."""


@dataclass(frozen=True)
class Hello:
    scheme: Scheme
    impl: str


class KemHarness:
    def __init__(self, argv: list[str], timeout_s: float = 10.0) -> None:
        if not argv:
            raise ValueError("empty harness command")
        self.argv = argv
        self.timeout_s = timeout_s
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - argv from the operator, no shell
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
            )
        except OSError as exc:
            raise EngineUnavailable(f"cannot start harness {argv[0]!r}: {exc}") from exc
        if self._proc.stdin is None or self._proc.stdout is None:  # pragma: no cover
            raise EngineUnavailable("harness pipes were not created")
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout
        self._buf = b""
        self._sel = selectors.DefaultSelector()
        self._sel.register(self._stdout, selectors.EVENT_READ)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._sel.close()
        if self._proc.poll() is None:
            try:
                self._stdin.close()
                self._proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                self._proc.kill()
                self._proc.wait()

    def _readline(self) -> str:
        while b"\n" not in self._buf:
            if len(self._buf) > MAX_LINE:
                raise HarnessError(f"answer longer than {MAX_LINE} bytes")
            if not self._sel.select(self.timeout_s):
                self._proc.kill()
                raise HarnessError(f"no answer within {self.timeout_s}s")
            chunk = os.read(self._stdout.fileno(), 65536)
            if not chunk:
                raise HarnessError(f"harness exited (rc={self._proc.wait()})")
            self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        return line.decode("ascii", errors="replace").rstrip("\r")

    def _send(self, *words: str) -> None:
        try:
            self._stdin.write((" ".join(words) + "\n").encode("ascii"))
        except OSError as exc:
            # The pipe breaks when the harness exits before it reads; say so.
            try:
                rc = self._proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                raise HarnessError(f"harness closed its input: {exc}") from exc
            raise HarnessError(f"harness exited (rc={rc})") from exc

    def request(self, *words: str) -> list[str]:
        self._send(*words)
        answer = self._readline().split()
        if answer[:1] == ["err"]:
            raise HarnessRefused(f"{words[0]}: {' '.join(answer[1:]) or 'error'}")
        if answer[:1] != ["ok"]:
            raise HarnessError(f"{words[0]}: unexpected answer {' '.join(answer)[:80]!r}")
        return answer[1:]

    def _hex(self, op: str, fields: list[str], n: int) -> list[bytes]:
        if len(fields) != n or not all(_HEX.fullmatch(f) for f in fields):
            raise HarnessError(f"{op}: expected {n} hex fields, got {' '.join(fields)[:80]!r}")
        return [bytes.fromhex(f) for f in fields]

    def hello(self) -> Hello:
        self._send("hello")
        line = self._readline()
        m = _HELLO.fullmatch(line)
        if m is None:
            raise HarnessError(f"not a {PROTOCOL} harness: {line[:80]!r}")
        try:
            scheme = Scheme(m["scheme"])
        except ValueError:
            raise HarnessError(f"unknown scheme {m['scheme']!r}") from None
        return Hello(scheme=scheme, impl=m["impl"])

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        ek, dk = self._hex("keygen", self.request("keygen", str(level), seed.hex()), 2)
        return ek, dk

    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        c, k = self._hex("encaps", self.request("encaps", str(level), ek.hex(), m.hex()), 2)
        return c, k

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        (k,) = self._hex("decaps", self.request("decaps", str(level), dk.hex(), c.hex()), 1)
        return k
