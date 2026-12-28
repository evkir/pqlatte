"""tlsfuzzer's ``test-tls13-mlkem.py`` as an external process.

tlsfuzzer is GPLv2, so it is never imported and not in the package:
``$PQLATTE_TLSFUZZER`` holds the command that starts the script, for example the lab
image (``docker run --rm --network host pqlatte-lab/tlsfuzzer:51aad6e``). PQLatte's
container image has it as a program of its own and sets the variable. The command
is split like a shell would split it but never run by a shell.

The lab image runs the script through ``wrapper.py``, which adds IPv4/IPv6 and
an SNI extension (``--sni NAME``) without touching how key shares are built.
When the target is a host name the engine passes ``--sni`` so a server that
selects its certificate by SNI, such as any CDN, answers the real host instead
of failing the control handshake. A command that points at the bare upstream
script instead has neither: it handles IP targets only and rejects ``--sni``.

Limits that stay: 5 s per message, and the server must use TLS 1.3 middlebox
compatibility mode.
"""

import ipaddress
import os
import shlex
import subprocess
from typing import Protocol

from pqlatte import keyshare
from pqlatte.engines import EngineUnavailable, NetworkEngine


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


ENV_COMMAND = "PQLATTE_TLSFUZZER"
# On top of the per-probe budget: starting a container is slower than a probe.
STARTUP_S = 20.0


class ProbeEngine(NetworkEngine, Protocol):
    def run(
        self, host: str, port: int, probes: list[str], timeout_s: float
    ) -> dict[str, str | None]: ...


class TlsFuzzerEngine:
    name = "tlsfuzzer-mlkem"

    def __init__(self, command: str | None = None) -> None:
        self.addresses: tuple[str, ...] = ()
        self.starttls: str | None = None  # not supported here; the packs refuse such targets
        value = command or os.environ.get(ENV_COMMAND, "")
        try:
            self.argv = shlex.split(value)
        except ValueError as exc:
            raise EngineUnavailable(f"bad {ENV_COMMAND}: {exc}") from None
        if not self.argv:
            raise EngineUnavailable(
                f"tlsfuzzer not configured (set {ENV_COMMAND} to the command "
                "that runs test-tls13-mlkem.py)"
            )

    def run(
        self, host: str, port: int, probes: list[str], timeout_s: float
    ) -> dict[str, str | None]:
        """Run the named probes. A probe that did not finish is missing or has an error."""
        results: dict[str, str | None] = {}
        for where in self.addresses or (host,):
            results = self._run(where, host, port, probes, timeout_s)
            if None in results.values():  # it works, so stay there
                self.addresses = (where,) if self.addresses else ()
                break
        return results

    def _run(
        self, where: str, host: str, port: int, probes: list[str], timeout_s: float
    ) -> dict[str, str | None]:
        # A host name gets an SNI; a bare IP cannot be a certificate name.
        sni = [] if _is_ip(host) else ["--sni", host]
        # -n 0: all named probes; the default is a random sample of 400.
        argv = [*self.argv, "-h", where, "-p", str(port), "-n", "0", "--no-fuzz", *sni, *probes]
        try:
            proc = subprocess.run(  # noqa: S603 - argv from the operator, no shell
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout_s * len(probes) + STARTUP_S,
                check=False,
            )
            out, err = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            # What was printed before the limit still counts.
            out, err = exc.stdout or b"", exc.stderr or b"timed out"
        except OSError as exc:
            raise EngineUnavailable(f"cannot start tlsfuzzer {self.argv[0]!r}: {exc}") from exc
        results = keyshare.parse_output(out.decode("utf-8", errors="replace"))
        if not results:
            tail = err.decode("utf-8", errors="replace").strip().splitlines()[-1:]
            raise EngineUnavailable(f"tlsfuzzer ran no probe: {''.join(tail)[:200] or 'no output'}")
        return results
