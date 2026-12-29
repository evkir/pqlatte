"""OpenSSH ``ssh -vv`` as an engine for SSH key exchanges and inventories.

Needs OpenSSH 9.9 or newer, the first release with mlkem768x25519-sha256.
The binary is taken from ``$PQLATTE_SSH`` or, failing that, ``ssh`` on
``PATH``. The client never authenticates: a relay ends the connection after the
key exchange, before any user name is sent. User config, keys, agent and every
authentication method are switched off as well.
"""

import base64
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Protocol

from pqlatte.engines import EngineUnavailable, NetworkEngine, TargetBlocked
from pqlatte.engines.ssh_relay import HandshakeRelay

ENV_BINARY = "PQLATTE_SSH"
MIN_VERSION = (9, 9)
PROBE_USER = "pqlatte"

_VERSION = re.compile(r"^OpenSSH_(\d+)\.(\d+)")
_KEX = re.compile(r"^debug1: kex: algorithm: (\S+)$", re.MULTILINE)
_SERVER_KEX = re.compile(
    r"^debug2: peer server KEXINIT proposal\n^debug2: KEX algorithms: (\S*)$", re.MULTILINE
)
_SOFTWARE = re.compile(
    r"^debug1: Remote protocol version \S+, remote software version (.+?)\s*$", re.MULTILINE
)
_LIST = re.compile(
    r"^debug2: (KEX algorithms|host key algorithms|ciphers [a-z]+|MACs [a-z]+): (\S*)$",
    re.MULTILINE,
)
_PEER_LISTS = "debug2: peer server KEXINIT proposal\n"
_BLOCKED = "banner line 0: Not allowed at this time"
# Whole lines: the server chooses its own version string, which ssh prints too, so
# these words can also stand in the middle of a line without having happened.
_COMPLETED = re.compile(r"^debug1: SSH2_MSG_NEWKEYS received$", re.MULTILINE)
_NO_KEX = re.compile(
    r"^Unable to negotiate with .*: no matching key exchange method found\.", re.MULTILINE
)
# Not key exchanges: extension and strict-KEX markers carried in the same list, and
# Dropbear's sign that it accepts a guessed first packet.
_PSEUDO = re.compile(
    r"^(ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com|kexguess2@matt\.ucc\.asn\.au)$"
)

# Never read user state or offer anything that identifies the operator.
_HARDENING = (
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


@dataclass(frozen=True)
class ServerAlgorithms:
    """What a server lists in its KEXINIT, sent before anything is agreed."""

    software: str | None
    kex: tuple[str, ...]
    host_keys: tuple[str, ...]
    ciphers: tuple[str, ...]  # both directions together
    macs: tuple[str, ...]


@dataclass(frozen=True)
class HostKey:
    """A host key the server proved it holds by signing the key exchange."""

    type: str  # "ssh-rsa", "ecdsa-sha2-nistp256"
    bits: int | None  # RSA only: the other types have a fixed size


class SshInventoryEngine(NetworkEngine, Protocol):
    def algorithms(self, host: str, port: int, timeout_s: float) -> ServerAlgorithms | None: ...

    def can_ask_for(self, algorithms: tuple[str, ...]) -> bool: ...

    def host_key(
        self, host: str, port: int, algorithms: tuple[str, ...], timeout_s: float
    ) -> HostKey | None: ...


class SshEngine(NetworkEngine, Protocol):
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
    ok = _COMPLETED.search(output) is not None
    m = _KEX.search(output)
    kex = m[1] if ok and m is not None and m[1] != "(no match)" else None
    s = _SERVER_KEX.search(output)
    server = _split(s[1]) if s else ()
    return KexResult(
        ok=ok and kex is not None,
        kex=kex,
        server_kex=server,
        refused=_NO_KEX.search(output) is not None,
        transcript=output,
    )


def _split(text: str) -> tuple[str, ...]:
    return tuple(a for a in text.split(",") if a and not _PSEUDO.match(a))


def parse_algorithms(output: str) -> ServerAlgorithms | None:
    """The server's own lists from ``ssh -vv`` output; None if it sent none."""
    before, found, peer = output.replace("\r\n", "\n").partition(_PEER_LISTS)
    if not found:
        return None
    lists: dict[str, dict[str, None]] = {}  # a dict keeps the server's order
    for kind, names in _LIST.findall(peer.partition("debug2: reserved")[0]):
        lists.setdefault(kind.split()[0], {}).update(dict.fromkeys(_split(names)))
    software = _SOFTWARE.search(before)
    return ServerAlgorithms(
        software=software[1] if software else None,
        kex=tuple(lists.get("KEX", ())),
        host_keys=tuple(lists.get("host", ())),
        ciphers=tuple(lists.get("ciphers", ())),
        macs=tuple(lists.get("MACs", ())),
    )


def _fields(blob: bytes) -> list[bytes]:
    """RFC 4251 strings: a 4-byte length, then the bytes."""
    out = []
    while blob:
        size = int.from_bytes(blob[:4])
        if len(blob) < 4 + size:
            raise ValueError("truncated SSH key")
        out.append(blob[4 : 4 + size])
        blob = blob[4 + size :]
    return out


def parse_known_host(line: str) -> HostKey:
    """Parse a ``known_hosts`` line. Raises ValueError if it is not one."""
    try:
        _, key_type, encoded = line.split()[:3]
        fields = _fields(base64.b64decode(encoded, validate=True))
    except ValueError as exc:
        raise ValueError(f"not a known_hosts line: {exc}") from None
    # ssh-rsa: name, public exponent, modulus (RFC 4253, 6.6)
    rsa = key_type == "ssh-rsa" and len(fields) == 3
    return HostKey(key_type, int.from_bytes(fields[2]).bit_length() if rsa else None)


class OpenSSHEngine:
    def __init__(self, binary: str | None = None) -> None:
        self.addresses: tuple[str, ...] = ()
        self.starttls: str | None = None  # not supported here; the packs refuse such targets
        path = binary or os.environ.get(ENV_BINARY) or shutil.which("ssh")
        if not path or not os.access(path, os.X_OK):
            raise EngineUnavailable(f"ssh not found (set {ENV_BINARY})")
        self.binary = path
        proc = self._run(["-V"], timeout_s=10)
        text = proc.stderr or proc.stdout
        self.version = parse_version(text)
        # "OpenSSH_10.6p2, OpenSSL ...": the patch level counts too
        self.name = f"openssh-ssh {text.split()[0].removeprefix('OpenSSH_').rstrip(',')}"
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
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )

    def key_exchange(
        self, host: str, port: int, kex: tuple[str, ...], timeout_s: float
    ) -> KexResult:
        return parse_ssh(self._connect(host, port, (f"KexAlgorithms={','.join(kex)}",), timeout_s))

    def _connect(self, host: str, port: int, options: tuple[str, ...], timeout_s: float) -> str:
        """Output of one key exchange; empty if it timed out. The first -o of a name wins.

        Goes through a relay that ends the connection before ssh asks for a
        login. Raises TargetBlocked if the server refuses this address.
        """
        args = ["-vv", "-F", "none"]
        for option in options:
            args += ["-o", option]
        args += [*_HARDENING, "-o", f"ConnectTimeout={max(1, int(timeout_s))}"]
        with HandshakeRelay(self.addresses or (host,), port, timeout_s) as relay:
            args += ["-p", str(relay.port), "-l", PROBE_USER, "--", "127.0.0.1", "true"]
            try:
                proc = self._run(args, timeout_s=timeout_s + 1)
            except subprocess.TimeoutExpired:
                return ""
        if _BLOCKED in proc.stderr:
            raise TargetBlocked(
                "the server refuses connections from this address for now (OpenSSH "
                "PerSourcePenalties); wait, then lower connections_per_minute"
            )
        failed = f"connect to {host} port {port}: {relay.error}\n" if relay.error else ""
        return proc.stdout + proc.stderr + failed

    def _supported(self, kind: str) -> tuple[str, ...]:
        return tuple(self._run(["-Q", kind], timeout_s=10).stdout.split())

    @cached_property
    def _everything(self) -> tuple[str, ...]:
        """Options that offer all this build has, so an old server still agrees."""
        kinds = {"KexAlgorithms": "kex", "Ciphers": "cipher", "MACs": "mac"}
        return tuple(f"{o}={','.join(self._supported(q))}" for o, q in kinds.items())

    @cached_property
    def _host_key_algorithms(self) -> frozenset[str]:
        return frozenset(self._supported("HostKeyAlgorithms"))

    def algorithms(self, host: str, port: int, timeout_s: float) -> ServerAlgorithms | None:
        return parse_algorithms(self._connect(host, port, (), timeout_s))

    def can_ask_for(self, algorithms: tuple[str, ...]) -> bool:
        """This build knows one of the host key algorithms. OpenSSH 10 has no ssh-dss."""
        return not self._host_key_algorithms.isdisjoint(algorithms)

    def host_key(
        self, host: str, port: int, algorithms: tuple[str, ...], timeout_s: float
    ) -> HostKey | None:
        """The key behind ``algorithms``; None if this build cannot ask or got no answer.

        ssh writes a key to known_hosts only after it checked the server's
        signature, so the file is the proof. It lives for one connection.
        """
        usable = [a for a in algorithms if a in self._host_key_algorithms]
        if not usable:
            return None
        with tempfile.TemporaryDirectory(prefix="pqlatte-") as tmp:
            known = Path(tmp) / "known_hosts"
            options = (
                f"HostKeyAlgorithms={','.join(usable)}",
                f"UserKnownHostsFile={known}",
                "HashKnownHosts=no",
                *self._everything,
            )
            self._connect(host, port, options, timeout_s)
            lines = known.read_text().splitlines() if known.exists() else []
        return parse_known_host(lines[0]) if lines else None
