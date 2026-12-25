"""The way from an address to a library file, on a made-up /proc and on the real one."""

import hashlib
import ipaddress
import os
import socket
import subprocess
import sys
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from typing import Any

import pytest

from pqlatte import server_process
from pqlatte.server_process import Library, LibraryUnknown, Server, openssl_files, sockets_to

LINUX = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid\n"
CRYPTO = "/usr/lib/libcrypto.so.3"
SSL = "/usr/lib/libssl.so.3"


def row(remote: str, inode: int) -> str:
    return f"   0: 0100007F:01BB {remote} 01 0:0 00:0 0 0 0 {inode} 1 0 20 4 30 10 -1\n"


def maps(*files: tuple[str, int]) -> str:
    anonymous = "7ffd0000-7ffd1000 rw-p 00000000 00:00 0 [stack]\n7f00-7f01 rw-p 0 00:00 0 \n"
    return anonymous + "".join(
        f"7f{i:02}0000-7f{i:02}1000 {mode} 00000000 08:01 {inode}      {path}\n"
        for i, (path, inode) in enumerate(files)
        for mode in ("r--p", "r-xp")
    )


def test_sockets_to() -> None:
    peer = (ipaddress.ip_address("172.17.0.1"), 0x9314)
    table = HEADER + row("00000000:0000", 1) + row("010011AC:9314", 77) + row("010011AC:9314", 0)
    assert sockets_to(table, peer) == {"77"}  # 0 is a connection nobody accepted yet
    mapped = HEADER + row("0000000000000000FFFF0000010011AC:9314", 78)
    assert sockets_to(mapped, peer) == {"78"}  # an IPv6 socket with an IPv4 client
    v6 = HEADER + row("B80D0120000000000000000001000000:9314", 79)
    assert sockets_to(v6, (ipaddress.ip_address("2001:db8::1"), 0x9314)) == {"79"}


def test_openssl_files() -> None:
    legacy = ("/usr/lib/ossl-modules/legacy.so", 9)
    text = maps((CRYPTO, 5), (SSL, 6), ("/lib/libc.so.6", 7), legacy)
    assert openssl_files(text, "nginx") == (Library(CRYPTO, 5), Library(SSL, 6))


@pytest.mark.parametrize(
    ("files", "why"),
    [
        ([], "has not loaded libcrypto.so"),
        ([(CRYPTO, 5)], "has not loaded libssl.so"),
        ([(CRYPTO, 5), ("/opt/libcrypto.so.3", 8), (SSL, 6)], "several libcrypto.so"),
        ([(f"{CRYPTO} (deleted)", 5), (SSL, 6)], "was replaced after nginx started"),
        ([(CRYPTO, 5), (SSL, 6), ("/lib/libgnutls.so.30", 7)], "another TLS library"),
        ([(CRYPTO, 5), (SSL, 6), ("/lib/ossl-modules/fips.so", 7)], "may use fips.so"),
        ([(CRYPTO, 5), (SSL, 6), ("/lib/engines-3/afalg.so", 7)], "may use afalg.so"),
    ],
)
def test_more_than_one_answer_is_no_answer(files: list[tuple[str, int]], why: str) -> None:
    with pytest.raises(LibraryUnknown, match=why):
        openssl_files(maps(*files), "nginx")


class FakeProc:
    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "self").mkdir(parents=True)
        (root / "self" / "maps").touch()

    def add(self, pid: int, text: str, environ: bytes = b"PATH=/bin\0") -> Path:
        process = self.root / str(pid)
        process.mkdir()
        (process / "comm").write_text("nginx\n")
        (process / "maps").write_text(text)
        (process / "environ").write_bytes(environ)
        return process


@pytest.fixture
def proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeProc:
    fake = FakeProc(tmp_path / "proc")
    monkeypatch.setattr(server_process, "PROC", fake.root)
    return fake


def owned_by(monkeypatch: pytest.MonkeyPatch, *pids: int) -> None:
    monkeypatch.setattr(server_process, "owner", lambda *_: nullcontext(set(pids)))


def test_find(proc: FakeProc, monkeypatch: pytest.MonkeyPatch) -> None:
    text = maps((CRYPTO, 5), (SSL, 6))
    owned_by(monkeypatch, 20, 21)
    for pid in (20, 21):
        proc.add(pid, text, b"A=1\0OPENSSL_ia32cap=~0x20\0")
    server = server_process.find(("::1",), 443, 1)
    assert server == Server(20, "nginx", Library(CRYPTO, 5), Library(SSL, 6), "~0x20")
    assert server.file == proc.root / "20" / "root" / "usr/lib/libcrypto.so.3"


def test_find_refuses(proc: FakeProc, monkeypatch: pytest.MonkeyPatch) -> None:
    owned_by(monkeypatch, 20, 21)
    proc.add(20, maps((CRYPTO, 5), (SSL, 6)))
    with pytest.raises(LibraryUnknown, match="cannot read process 21"):
        server_process.find(("::1",), 443, 1)
    proc.add(21, maps((CRYPTO, 55), (SSL, 6)))
    with pytest.raises(LibraryUnknown, match="different libraries"):
        server_process.find(("::1",), 443, 1)
    (proc.root / "self" / "maps").unlink()
    with pytest.raises(LibraryUnknown, match="needs Linux"):
        server_process.find(("::1",), 443, 1)


def test_copy(proc: FakeProc, tmp_path: Path) -> None:
    process = proc.add(20, "")
    original = process / "root" / "usr" / "lib" / "libcrypto.so.3"
    original.parent.mkdir(parents=True)
    original.write_bytes(b"library")
    to = tmp_path / "copy.so"
    good = Server(20, "nginx", Library(CRYPTO, original.stat().st_ino), Library(SSL, 6))
    assert server_process.copy(good, to) == hashlib.sha256(b"library").hexdigest()
    assert to.read_bytes() == b"library"
    with pytest.raises(LibraryUnknown, match="is not the file nginx runs"):
        server_process.copy(Server(20, "nginx", Library(CRYPTO, 1), Library(SSL, 6)), to)
    original.unlink()
    with pytest.raises(LibraryUnknown, match="cannot read /usr/lib/libcrypto"):
        server_process.copy(good, to)


def test_copy_from_a_chrooted_server(
    proc: FakeProc, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mapping = tmp_path / "library"
    mapping.write_bytes(b"library")
    library = Library(CRYPTO, mapping.stat().st_ino)
    process = proc.add(20, maps((SSL, 6), (CRYPTO, library.inode)))
    (process / "root").mkdir()  # the empty directory it has locked itself into
    (process / "map_files").mkdir()
    (process / "map_files" / "7f010000-7f011000").symlink_to(mapping)
    server = Server(20, "haproxy", library, Library(SSL, 6))
    assert (
        server_process.copy(server, tmp_path / "copy.so") == hashlib.sha256(b"library").hexdigest()
    )

    real = Path.open

    def without_root(path: Path, *args: Any, **kwargs: Any) -> object:
        if "map_files" in path.parts:
            raise PermissionError
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", without_root)
    with pytest.raises(LibraryUnknown, match="runs in a chroot, run PQLatte with sudo"):
        server_process.copy(server, tmp_path / "copy.so")


@LINUX
def test_owner_is_the_other_end_of_the_connection() -> None:
    """This very process is the server here."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        accepted = []

        def accept_then_look(*args: object) -> tuple[set[int], bool]:
            accepted.append(server.accept()[0])
            return look(*args)  # type: ignore[arg-type]

        look = server_process._owners
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(server_process, "_owners", accept_then_look)
            with server_process.owner(("127.0.0.1",), port, 5) as pids:
                assert pids == {os.getpid()}
        assert accepted[0].recv(3) == server_process.FIRST_BYTES
        accepted[0].close()


def enter(owner: AbstractContextManager[object]) -> None:
    with owner:
        pytest.fail("somebody answered")


@LINUX
def test_nobody_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        # Never accepted, so the connection has no owner.
        monkeypatch.setattr(server_process, "_owners", lambda _: (set(), False))
        with pytest.raises(LibraryUnknown, match="run PQLatte on the server"):
            enter(server_process.owner(("127.0.0.1",), port, 0.1))
        monkeypatch.setattr(server_process, "_owners", lambda _: (set(), True))
        monkeypatch.setattr(os, "geteuid", lambda: 1000)
        with pytest.raises(LibraryUnknown, match="run it with sudo"):
            enter(server_process.owner(("127.0.0.1",), port, 0.1))
    with pytest.raises(LibraryUnknown, match="no connection"):
        enter(server_process.owner(("127.0.0.1",), port, 1))


def test_processes_that_cannot_be_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "proc"
    peer = (ipaddress.ip_address("10.0.0.1"), 0x9314)
    for pid, inode in ((1, 0), (2, 7), (3, 8)):
        (root / str(pid) / "ns").mkdir(parents=True)
        (root / str(pid) / "ns" / "net").symlink_to(f"net:[{pid}]")
        (root / str(pid) / "net").mkdir()  # no tcp6, as on a kernel without IPv6
        (root / str(pid) / "net" / "tcp").write_text(HEADER + row("0100000A:9314", inode))
        (root / str(pid) / "fd").mkdir()
    (root / "2" / "fd" / "5").symlink_to("socket:[7]")
    (root / "2" / "fd" / "6").touch()  # not a link: closed and reused meanwhile
    (root / "4").mkdir()  # ended
    monkeypatch.setattr(server_process, "PROC", root)
    real = os.readlink

    def readlink(path: Path) -> str:
        if path.parts[-3:] == ("3", "ns", "net"):
            raise PermissionError
        if path.name == "6":
            raise FileNotFoundError
        return real(path)

    monkeypatch.setattr(os, "readlink", readlink)
    assert server_process._owners(peer) == ({2}, True)


# Forks for the one connection it takes, sends nothing first, and hangs up if the client
# speaks before it: what PostgreSQL and Postfix do between them.
FORKING_SERVER = """
import os, socket, ssl
server = socket.create_server(("127.0.0.1", 0))
print(server.getsockname()[1], flush=True)
conn = server.accept()[0]
if os.fork() == 0:
    server.close()
    conn.recv(1)
    os._exit(0)
conn.close()
os.wait()
"""


def _shared_openssl() -> bool:
    import ssl  # noqa: F401, PLC0415 - so that this process has loaded its OpenSSL

    names = {Path(f.path).name for f in server_process.mapped(Path("/proc/self/maps").read_text())}
    return any(n.startswith("libssl.so.3") for n in names)


@LINUX
def test_a_process_that_lives_as_long_as_its_connection(tmp_path: Path) -> None:
    if not _shared_openssl():
        pytest.skip("this Python carries OpenSSL inside itself")
    argv = [sys.executable, "-c", FORKING_SERVER]
    with subprocess.Popen(argv, stdout=subprocess.PIPE, text=True) as server:
        assert server.stdout is not None
        port = int(server.stdout.readline())
        found = server_process.find(("127.0.0.1",), port, 5, "postgres")
        assert server.wait(5) == 0  # and with it the process that was found
    assert found.pid != server.pid
    sha256 = server_process.copy(found, tmp_path / "copy.so")
    assert sha256 == hashlib.sha256(Path(found.libcrypto.path).read_bytes()).hexdigest()
