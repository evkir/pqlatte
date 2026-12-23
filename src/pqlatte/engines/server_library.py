"""Runs a library file taken from a server as a KEM harness.

The file is code from the server, so it runs in a process of its own, and never
as root: under sudo it gets the rights of the user who called sudo, otherwise
those of ``nobody``.
"""

import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pqlatte import server_process
from pqlatte.engines.harness import HarnessError
from pqlatte.engines.kem_harness import KemHarness
from pqlatte.server_process import LibraryUnknown, Server

NOBODY = 65534


def _unprivileged() -> int | None:
    """The user to run as, or None to stay who we are."""
    if os.geteuid() != 0:
        return None
    caller = os.environ.get("SUDO_UID", "")
    return int(caller) if caller.isdigit() and int(caller) else NOBODY


def _environment(server: Server) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("OPENSSL_", "LD_"))}
    env["OPENSSL_CONF"] = os.devnull  # built-in providers only, no engine or module
    if server.cpu_mask is not None:
        env["OPENSSL_ia32cap"] = server.cpu_mask
    return env


def _check_loaded(pid: int, file: Path) -> None:
    """The harness must run the copy, and no other libcrypto."""
    maps = (server_process.PROC / str(pid) / "maps").read_text(errors="replace")
    loaded = {f.path for f in server_process.mapped(maps) if "libcrypto" in Path(f.path).name}
    if loaded != {str(file)}:
        raise HarnessError(f"the harness runs {sorted(loaded)}, not the server's library")


@contextmanager
def open_library(server: Server, timeout_s: float) -> Iterator[tuple[KemHarness, str]]:
    """A harness on a copy of the server's libcrypto, and the copy's SHA-256."""
    user = _unprivileged()
    with tempfile.TemporaryDirectory(prefix="pqlatte-") as name:
        file = Path(name).resolve() / "libcrypto.so.3"
        sha256 = server_process.copy(server, file)
        file.chmod(0o400)
        if user is not None:
            for path in (file, file.parent):
                os.chown(path, user, -1)
        argv = [sys.executable, "-m", "pqlatte.adapters.openssl", "kem", str(file)]
        with KemHarness(argv, timeout_s, env=_environment(server), user=user) as harness:
            try:
                harness.hello()
            except HarnessError as exc:
                raise LibraryUnknown(
                    f"{server.libcrypto.path} does not start outside the server ({exc}):"
                    " a container with another C library, such as Alpine, or missing files"
                ) from None
            _check_loaded(harness.pid, file)
            yield harness, sha256
