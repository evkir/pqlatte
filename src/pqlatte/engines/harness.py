"""Line protocol shared by all harnesses: one small program per library.

PQLatte writes one request per line to the harness's stdin and reads one line
back: ``ok <hex>...`` or ``err <reason>``. The library under test runs in that
other process, so a crash or a hang there is an error here and nothing more.
What the requests are is up to each protocol: see kem_harness and sig_harness
in this package. One is shared and optional, for benchmarks:

    > bench <count> <request>          count: 1 to 1000
    < ok <cpu us> <wall us> <peak KiB> <ns>...

It runs the request ``count`` times and gives the time of each. Only the
harness can time itself: a trip through the pipe takes longer than an ML-KEM
operation. Timed is the library's work from input bytes to output bytes,
without the hex. The CPU and wall time are of the whole batch, the peak is the
harness's resident memory since its start (0 if unknown). A harness without
this request answers ``err``, like to any other it does not know.
"""

import os
import re
import selectors
import subprocess
import time
from dataclasses import dataclass
from types import TracebackType
from typing import Self

from pqlatte.engines import EngineUnavailable

MAX_LINE = 1 << 18  # an SLH-DSA signature is up to 49856 bytes, twice that in hex
MAX_BATCH = 1000
_HEX = re.compile(r"^(?:[0-9a-f]{2})+$")


class HarnessError(Exception):
    """The harness broke the protocol, timed out, exited or reported an error."""


class HarnessRefused(HarnessError):
    """The harness answered ``err``: it is alive but cannot do this request."""


@dataclass(frozen=True)
class Timing:
    cpu_us: int
    wall_us: int
    peak_kib: int
    ns: tuple[int, ...]


class LineHarness:
    def __init__(
        self,
        argv: list[str],
        timeout_s: float = 10.0,
        *,
        env: dict[str, str] | None = None,
        user: int | None = None,  # for root: the user (and group) id to run as
    ) -> None:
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
                env=env,
                user=user,
                group=user,
                extra_groups=None if user is None else [],
            )
        except OSError as exc:
            raise EngineUnavailable(f"cannot start harness {argv[0]!r}: {exc}") from exc
        if self._proc.stdin is None or self._proc.stdout is None:  # pragma: no cover
            raise EngineUnavailable("harness pipes were not created")
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout
        self._buf = b""
        self._deadline = 0.0
        # A harness that stops reading fills the pipe; a blocking write would then
        # wait for ever.
        os.set_blocking(self._stdin.fileno(), False)
        self._out = selectors.DefaultSelector()
        self._out.register(self._stdout, selectors.EVENT_READ)
        self._in = selectors.DefaultSelector()
        self._in.register(self._stdin, selectors.EVENT_WRITE)

    @property
    def pid(self) -> int:
        return self._proc.pid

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
        self._out.close()
        self._in.close()
        if self._proc.poll() is None:
            try:
                self._stdin.close()
                self._proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                self._proc.kill()
                self._proc.wait()

    def _wait(self, ready: selectors.BaseSelector, what: str) -> None:
        """Until the pipe is ready, but not past the time for this request."""
        left = self._deadline - time.monotonic()
        if left <= 0 or not ready.select(left):
            self._proc.kill()
            raise HarnessError(f"{what} within {self.timeout_s}s")

    def readline(self) -> str:
        """The answer to the last ``send``; both share one time limit."""
        while b"\n" not in self._buf:
            if len(self._buf) > MAX_LINE:
                raise HarnessError(f"answer longer than {MAX_LINE} bytes")
            self._wait(self._out, "no answer")
            chunk = os.read(self._stdout.fileno(), 65536)
            if not chunk:
                raise HarnessError(f"harness exited (rc={self._proc.wait()})")
            self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        return line.decode("ascii", errors="replace").rstrip("\r")

    def send(self, *words: str) -> None:
        data = memoryview((" ".join(words) + "\n").encode("ascii"))
        self._deadline = time.monotonic() + self.timeout_s
        try:
            while data:
                self._wait(self._in, "request not read")
                data = data[os.write(self._stdin.fileno(), data) :]
        except OSError as exc:
            # The pipe breaks when the harness exits before it reads; say so.
            try:
                rc = self._proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                raise HarnessError(f"harness closed its input: {exc}") from exc
            raise HarnessError(f"harness exited (rc={rc})") from exc

    def request(self, *words: str) -> list[str]:
        self.send(*words)
        answer = self.readline().split()
        if answer[:1] == ["err"]:
            raise HarnessRefused(f"{words[0]}: {' '.join(answer[1:]) or 'error'}")
        if answer[:1] != ["ok"]:
            raise HarnessError(f"{words[0]}: unexpected answer {' '.join(answer)[:80]!r}")
        return answer[1:]

    def bench(self, count: int, *words: str) -> Timing:
        fields = self.request("bench", str(count), *words)
        if len(fields) != count + 3 or not all(f.isascii() and f.isdigit() for f in fields):
            raise HarnessError(f"bench: expected {count + 3} numbers, got {len(fields)} fields")
        cpu, wall, peak, *ns = map(int, fields)
        return Timing(cpu_us=cpu, wall_us=wall, peak_kib=peak, ns=tuple(ns))

    def hex_fields(self, op: str, fields: list[str], n: int) -> list[bytes]:
        if len(fields) != n or not all(_HEX.fullmatch(f) for f in fields):
            raise HarnessError(f"{op}: expected {n} hex fields, got {' '.join(fields)[:80]!r}")
        return [bytes.fromhex(f) for f in fields]
