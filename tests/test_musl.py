"""The library that stands in for musl when a server's libcrypto comes from Alpine."""

import ctypes
import os
import platform
from pathlib import Path

import pytest

from pqlatte.engines import musl

ALPINE = b"\x7fELF...\0" + musl.NAME + b"\0libcrypto.so.3\0"
HERE = platform.libc_ver()[0] == "glibc" and os.uname().machine == musl.MACHINE


@pytest.fixture
def glibc_x86(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(platform, "libc_ver", lambda: ("glibc", "2.41"))
    monkeypatch.setattr(os, "uname", lambda: os.uname_result(("Linux", "h", "6", "1", "x86_64")))


@pytest.mark.skipif(not HERE, reason="needs glibc on x86-64")
def test_the_loader_takes_it_for_musl(tmp_path: Path) -> None:
    file = musl.prepare(ALPINE, tmp_path)
    assert file is not None
    library = ctypes.CDLL(str(file))
    assert library.atexit(None) == 0
    # All else comes from the C library that this very process runs on.
    assert library.getpid() == os.getpid()
    with pytest.raises(AttributeError):
        _ = library.no_such_function


@pytest.mark.usefixtures("glibc_x86")
def test_only_a_library_built_for_musl_gets_one(tmp_path: Path) -> None:
    assert musl.prepare(b"\x7fELF...\0libc.so.6\0", tmp_path) is None
    assert musl.prepare(b"mentions " + musl.NAME, tmp_path) is None
    assert not list(tmp_path.iterdir())
    assert musl.prepare(ALPINE, tmp_path) == tmp_path / "libc.musl-x86_64.so.1"


@pytest.mark.usefixtures("glibc_x86")
@pytest.mark.parametrize(("libc", "machine"), [("", "x86_64"), ("glibc", "aarch64")])
def test_not_on_other_machines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, libc: str, machine: str
) -> None:
    """On musl itself the file just loads, and on Arm the locks differ in size."""
    monkeypatch.setattr(platform, "libc_ver", lambda: (libc, ""))
    monkeypatch.setattr(os, "uname", lambda: os.uname_result(("Linux", "h", "6", "1", machine)))
    assert musl.prepare(ALPINE, tmp_path) is None
