"""Which process answers a TCP address, and which OpenSSL files it has loaded.

Linux only, and only for servers on this machine, containers included. The way
from an address to a file has no guess in it:

1. connect, and look for the other end of that very connection in the socket
   tables under /proc. A process that merely listens on the port could be
   bypassed by a NAT rule; the owner of the other end cannot.
   Everything below happens while that connection is open: PostgreSQL, vsftpd and
   others start a process for each one and end it with the connection.
2. take the libraries from that process's memory map, not from a package
   manager or a search path: after an update a server still runs the old file.
3. open the file as the server sees it (/proc/PID/root) and compare its inode
   with the one that is mapped. A server that has locked itself into an empty
   directory (chroot) no longer sees it: then open the mapping itself
   (/proc/PID/map_files), which needs root.

Whatever leaves more than one answer raises LibraryUnknown. Reading another
user's process needs root.
"""

import hashlib
import ipaddress
import os
import re
import socket
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import BinaryIO

PROC = Path("/proc")
POLL_S = 0.05
# Enough for a server with TCP_DEFER_ACCEPT (Apache) to take the connection:
# the start of a TLS record, as every client sends it.
FIRST_BYTES = b"\x16\x03\x01"

_MAPPED = re.compile(r"^(?P<range>\S+) \S+ \S+ \S+ (?P<inode>\d+) +(?P<path>/.*)$", re.M)
_DELETED = " (deleted)"
# Another TLS library in the process: which one did the handshake is not known.
_OTHER_TLS = ("libgnutls.", "libssl3.", "libwolfssl.", "libmbedtls.", "libs2n.", "libbotan-")

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Endpoint = tuple[Address, int]


class LibraryUnknown(Exception):
    """It cannot be told which library file serves this address."""


@dataclass(frozen=True)
class Library:
    """A shared library as mapped by a process."""

    path: str  # as the process sees it
    inode: int


@dataclass(frozen=True)
class Server:
    pid: int
    name: str
    libcrypto: Library
    libssl: Library
    cpu_mask: str | None = None  # its $OPENSSL_ia32cap, which picks code paths
    # libcrypto as read while the process was certainly there; None if that failed.
    image: bytes | None = field(default=None, repr=False, compare=False)

    @property
    def file(self) -> Path:
        """libcrypto, opened through the server's own root directory."""
        return PROC / str(self.pid) / "root" / self.libcrypto.path.lstrip("/")


def _address(text: str) -> Address:
    address = ipaddress.ip_address(text.partition("%")[0])
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return mapped or address


def _hex_endpoint(field: str) -> Endpoint:
    """``0100007F:1F90``: the address in 32-bit words of the machine's byte order."""
    address, _, port = field.partition(":")
    raw = bytes.fromhex(address)
    words = [raw[i : i + 4][::-1] for i in range(0, len(raw), 4)]
    return _address(str(ipaddress.ip_address(b"".join(words)))), int(port, 16)


def sockets_to(table: str, peer: Endpoint) -> set[str]:
    """Inodes of the connections in a /proc/net/tcp table whose other end is ``peer``."""
    found = set()
    for line in table.splitlines()[1:]:
        fields = line.split()
        # Inode 0: in the backlog, no process has accepted it yet.
        if len(fields) > 9 and fields[9] != "0" and _hex_endpoint(fields[2]) == peer:
            found.add(fields[9])
    return found


def _processes() -> Iterator[Path]:
    return (p for p in PROC.iterdir() if p.name.isdigit())


def _owners(peer: Endpoint) -> tuple[set[int], bool]:
    """Processes that hold the other end, and whether some could not be looked into."""
    tables: dict[str, set[str]] = {}
    owners: set[int] = set()
    hidden = False
    for process in _processes():
        try:
            space = os.readlink(process / "ns" / "net")
            if space not in tables:
                texts = [_table(process / "net" / t) for t in ("tcp", "tcp6")]
                tables[space] = set().union(*(sockets_to(t, peer) for t in texts))
            if not tables[space]:
                continue
            wanted = {f"socket:[{inode}]" for inode in tables[space]}
            if any(_link(fd) in wanted for fd in (process / "fd").iterdir()):
                owners.add(int(process.name))
        except PermissionError:
            hidden = True
        except OSError:  # it ended while we looked
            continue
    return owners, hidden


def _table(path: Path) -> str:
    try:
        return path.read_text()
    except FileNotFoundError:  # a kernel without IPv6 has no tcp6
        return ""


def _link(path: Path) -> str:
    try:
        return os.readlink(path)
    except FileNotFoundError:  # closed since the directory was read
        return ""


def _connect(where: tuple[str, ...], port: int, timeout_s: float) -> socket.socket:
    problem: OSError | None = None
    for host in where:
        try:
            return socket.create_connection((host, port), timeout=timeout_s)
        except OSError as exc:
            problem = exc
    raise LibraryUnknown(f"no connection: {problem}")


@contextmanager
def owner(
    where: tuple[str, ...], port: int, timeout_s: float, first_bytes: bytes = FIRST_BYTES
) -> Iterator[set[int]]:
    """The processes at the other end of one new connection, which stays open meanwhile."""
    deadline = time.monotonic() + timeout_s
    with _connect(where, port, timeout_s) as conn:
        name = conn.getsockname()
        conn.sendall(first_bytes)
        while True:
            pids, hidden = _owners((_address(name[0]), name[1]))
            if pids:
                yield pids
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(POLL_S)
    if hidden and os.geteuid() != 0:
        raise LibraryUnknown("no permission to look into the server's process, run it with sudo")
    raise LibraryUnknown("no process on this machine answers there, run PQLatte on the server")


def mapped(maps: str) -> set[Library]:
    """The files in a /proc/PID/maps."""
    return {Library(m["path"], int(m["inode"])) for m in _MAPPED.finditer(maps)}


def _only(files: set[Library], prefix: str, who: str) -> Library:
    found = {f for f in files if PurePosixPath(f.path).name.startswith(prefix)}
    if not found:
        raise LibraryUnknown(
            f"{who} has not loaded {prefix}: it links OpenSSL statically or uses another library"
        )
    if len(found) > 1:
        raise LibraryUnknown(f"{who} has loaded several {prefix}")
    library = found.pop()
    if library.path.endswith(_DELETED):
        path = library.path.removesuffix(_DELETED)
        raise LibraryUnknown(f"{path} was replaced after {who} started, which runs the old one")
    return library


def openssl_files(maps: str, who: str) -> tuple[Library, Library]:
    """The one libcrypto and the one libssl of a process, or LibraryUnknown."""
    files = mapped(maps)
    for path in (PurePosixPath(f.path) for f in files):
        if path.name.startswith(_OTHER_TLS):
            raise LibraryUnknown(f"{who} has loaded another TLS library too: {path.name}")
        module = path.parent.name in {"ossl-modules", "engines-3"}
        if module and path.name.partition(".")[0] != "legacy":
            raise LibraryUnknown(f"{who} may use {path.name} instead of libcrypto's own code")
    return _only(files, "libcrypto.so", who), _only(files, "libssl.so", who)


def _cpu_mask(environ: bytes) -> str | None:
    key = b"OPENSSL_ia32cap="
    for item in environ.split(b"\0"):
        if item.startswith(key):
            return item.removeprefix(key).decode("ascii", errors="replace")
    return None


def _server(pid: int) -> Server:
    process = PROC / str(pid)
    try:
        name = (process / "comm").read_text(errors="replace").strip()
        maps = (process / "maps").read_text(errors="replace")
        environ = (process / "environ").read_bytes()
    except OSError as exc:
        raise LibraryUnknown(f"cannot read process {pid}: {exc.strerror}") from None
    libcrypto, libssl = openssl_files(maps, f"{name} (pid {pid})")
    return Server(pid, name, libcrypto, libssl, _cpu_mask(environ))


def find(
    where: tuple[str, ...], port: int, timeout_s: float, starttls: str | None = None
) -> Server:
    """The server at an address. ``where``: its name or addresses, tried in order.

    With ``starttls`` nothing is sent: Postfix hangs up on a client that talks first.
    """
    if not (PROC / "self" / "maps").exists():
        raise LibraryUnknown("needs Linux: there is no /proc here")
    with owner(where, port, timeout_s, b"" if starttls else FIRST_BYTES) as pids:
        servers = [_server(pid) for pid in sorted(pids)]
        if len({(s.libcrypto, s.libssl, s.cpu_mask) for s in servers}) != 1:
            raise LibraryUnknown("the connection is shared by processes with different libraries")
        try:
            return replace(servers[0], image=_read(servers[0]))
        except (LibraryUnknown, OSError):  # copy() tries again and gives the reason
            return servers[0]


def _open(server: Server) -> BinaryIO:
    """The mapped libcrypto: by its path, or for a chrooted server by its mapping."""
    try:
        return server.file.open("rb")
    except FileNotFoundError:
        process = PROC / str(server.pid)
        for m in _MAPPED.finditer((process / "maps").read_text(errors="replace")):
            if Library(m["path"], int(m["inode"])) == server.libcrypto:
                try:
                    return (process / "map_files" / m["range"]).open("rb")
                except PermissionError:
                    raise LibraryUnknown(
                        f"{server.name} runs in a chroot, run PQLatte with sudo"
                    ) from None
        raise


def _read(server: Server) -> bytes:
    with _open(server) as src:
        # Not the device: overlayfs and btrfs show one in stat and another in maps.
        if os.fstat(src.fileno()).st_ino != server.libcrypto.inode:
            raise LibraryUnknown(f"{server.libcrypto.path} is not the file {server.name} runs")
        return src.read()


def copy(server: Server, to: Path) -> str:
    """Copy the mapped libcrypto to ``to`` and return its SHA-256.

    What is tested and what is hashed are then the same bytes, whatever happens
    to the original.
    """
    try:
        image = _read(server) if server.image is None else server.image
        to.write_bytes(image)
    except OSError as exc:
        raise LibraryUnknown(f"cannot read {server.libcrypto.path}: {exc.strerror}") from None
    return hashlib.sha256(image).hexdigest()
