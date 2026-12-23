"""Line protocol shared by all harnesses: one small program per library.

PQLatte writes one request per line to the harness's stdin and reads one line
back: ``ok <hex>...`` or ``err <reason>``. The library under test runs in that
other process, so a crash or a hang there is an error here and nothing more.
What the requests are is up to each protocol: see kem_harness and sig_harness
in this package.
"""

import os
import re
import selectors
import subprocess
from types import TracebackType
from typing import Self

from pqlatte.engines import EngineUnavailable

MAX_LINE = 1 << 18  # an SLH-DSA signature is up to 49856 bytes, twice that in hex
_HEX = re.compile(r"^(?:[0-9a-f]{2})+$")


class HarnessError(Exception):
    """The harness broke the protocol, timed out, exited or reported an error."""


class HarnessRefused(HarnessError):
    """The harness answered ``err``: it is alive but cannot do this request."""


class LineHarness:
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

    def readline(self) -> str:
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

    def send(self, *words: str) -> None:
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
        self.send(*words)
        answer = self.readline().split()
        if answer[:1] == ["err"]:
            raise HarnessRefused(f"{words[0]}: {' '.join(answer[1:]) or 'error'}")
        if answer[:1] != ["ok"]:
            raise HarnessError(f"{words[0]}: unexpected answer {' '.join(answer)[:80]!r}")
        return answer[1:]

    def hex_fields(self, op: str, fields: list[str], n: int) -> list[bytes]:
        if len(fields) != n or not all(_HEX.fullmatch(f) for f in fields):
            raise HarnessError(f"{op}: expected {n} hex fields, got {' '.join(fields)[:80]!r}")
        return [bytes.fromhex(f) for f in fields]
