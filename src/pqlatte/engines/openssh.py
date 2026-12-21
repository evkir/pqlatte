"""OpenSSH ``ssh -vv`` as an SSH key exchange engine.

Needs OpenSSH 9.9 or newer, the first release with mlkem768x25519-sha256.
The binary is taken from ``$PQLATTE_SSH`` or, failing that, ``ssh`` on
``PATH``. The client never authenticates: user config, keys, agent and every
authentication method are switched off, so a scanned server learns nothing
about the operator beyond the probe itself.
"""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol

from pqlatte.engines import EngineUnavailable

ENV_BINARY = "PQLATTE_SSH"
MIN_VERSION = (9, 9)
PROBE_USER = "pqlatte"

_VERSION = re.compile(r"^OpenSSH_(\d+)\.(\d+)")
_KEX = re.compile(r"^debug1: kex: algorithm: (\S+)$", re.MULTILINE)
_SERVER_KEX = re.compile(
    r"^debug2: peer server KEXINIT proposal\n^debug2: KEX algorithms: (\S*)$", re.MULTILINE
)
_COMPLETED = "SSH2_MSG_NEWKEYS received"
_NO_KEX = "no matching key exchange method found"
# Not key exchanges: extension and strict-KEX markers carried in the same list.
_PSEUDO = re.compile(r"^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com)$")

# Never read user state or offer anything that identifies the operator.
_HARDENING = (
    "-F", "none",
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "GlobalKnownHostsFile=/dev/null",
    "-o", "IdentityFile=none",
    "-o", "IdentitiesOnly=yes",
    "-o", "IdentityAgent=none",
    "-o", "PubkeyAuthentication=no",
    "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "HostbasedAuthentication=no",
    "-o", "GSSAPIAuthentication=no",
)  # fmt: skip


@dataclass(frozen=True)
class KexResult:
    """What one ``ssh -vv`` run saw."""

    ok: bool
    kex: str | None
    # The server's KEXINIT list, when it got that far.
    server_kex: tuple[str, ...]
    # True if the server shared none of the offered key exchanges.
    refused: bool
    transcript: str


class SshEngine(Protocol):
    name: str

    def key_exchange(
        self, host: str, port: int, kex: tuple[str, ...], timeout_s: float
    ) -> KexResult: ...


def parse_version(text: str) -> tuple[int, int]:
    m = _VERSION.match(text.strip())
    if m is None:
        raise EngineUnavailable(f"not an OpenSSH version string: {text.strip()!r}")
    return int(m[1]), int(m[2])


def parse_ssh(output: str) -> KexResult:
    """Parse ``ssh -vv`` output. Pure, so it is tested on saved transcripts."""
    # ssh ends its debug lines with CRLF; text-mode pipes usually fold that.
    output = output.replace("\r\n", "\n")
    ok = _COMPLETED in output
    m = _KEX.search(output)
    kex = m[1] if ok and m is not None and m[1] != "(no match)" else None
    s = _SERVER_KEX.search(output)
    server = tuple(a for a in s[1].split(",") if a and not _PSEUDO.match(a)) if s else ()
    return KexResult(
        ok=ok and kex is not None,
        kex=kex,
        server_kex=server,
        refused=_NO_KEX in output,
        transcript=output,
    )


class OpenSSHEngine:
    name = "openssh-ssh"

    def __init__(self, binary: str | None = None) -> None:
        path = binary or os.environ.get(ENV_BINARY) or shutil.which("ssh")
        if not path or not os.access(path, os.X_OK):
            raise EngineUnavailable(f"ssh not found (set {ENV_BINARY})")
        self.binary = path
        proc = self._run(["-V"], timeout_s=10)
        self.version = parse_version(proc.stderr or proc.stdout)
        if self.version < MIN_VERSION:
            have = ".".join(map(str, self.version))
            raise EngineUnavailable(
                f"OpenSSH {have} has no mlkem768x25519; need 9.9+ (set {ENV_BINARY})"
            )

    def _run(self, args: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [self.binary, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )

    def key_exchange(
        self, host: str, port: int, kex: tuple[str, ...], timeout_s: float
    ) -> KexResult:
        args = ["-vv", *_HARDENING, "-o", f"ConnectTimeout={max(1, int(timeout_s))}"]
        args += ["-o", f"KexAlgorithms={','.join(kex)}", "-p", str(port), "-l", PROBE_USER]
        args += ["--", host, "true"]
        try:
            proc = self._run(args, timeout_s=timeout_s + 1)
        except subprocess.TimeoutExpired:
            return KexResult(ok=False, kex=None, server_kex=(), refused=False, transcript="")
        return parse_ssh(proc.stdout + proc.stderr)
