"""Lets a glibc machine load a libcrypto that was built for musl, as in Alpine.

Such a file asks the loader for musl's libc by name, and two C libraries do not fit in
one process. But the functions that libcrypto takes from musl exist in glibc under the
same names, with one exception: ``atexit``, which glibc links into every program instead
of keeping it in its shared library. So the harness gets a small library that carries
musl's name, has an ``atexit`` that does nothing, and leads to glibc for the rest. The
libcrypto itself stays as it is, to the last byte.

Only on x86-64, where locks and the other structures that libcrypto shares with the C
library have the same size in both. On 64-bit Arm a mutex takes 40 bytes in musl and 48
in glibc: the library loads there too and even answers right, but glibc writes past the
end of its locks.

If the file needs another function that glibc lacks, the loader refuses it.
"""

import os
import platform
import struct
from pathlib import Path

GLIBC = b"libc.so.6"
MACHINE = "x86_64"
NAME = b"libc.musl-x86_64.so.1"
_X86_64 = 62
_RETURN_0 = bytes.fromhex("31c0c3")  # xor eax, eax; ret

_HEADER = "<16sHHIQQQIHHHHHH"
_SEGMENT = "<IIQQQQQQ"
_SYMBOL = "<IBBHQQ"
_LOAD, _DYNAMIC, _STACK = 1, 2, 0x6474E551
_X, _W, _R = 1, 2, 4
_PAGE = 0x1000
_NEEDED, _HASH, _STRTAB, _SYMTAB, _STRSZ, _SYMENT, _SONAME = 1, 4, 5, 6, 10, 11, 14


def wants(image: bytes) -> bool:
    """Whether a library was built for musl."""
    return b"\0" + NAME + b"\0" in image


def substitute() -> bytes:
    """The library in place of musl.

    One page of file, mapped twice: once to run, once writable, because the loader
    writes into the dynamic section.
    """
    strings = b"\0atexit\0" + GLIBC + b"\0" + NAME + b"\0"

    def text(wanted: bytes) -> int:
        return strings.index(b"\0" + wanted + b"\0") + 1

    start, segment_size = struct.calcsize(_HEADER), struct.calcsize(_SEGMENT)
    code_at = start + 4 * segment_size
    symbols_at = code_at + 16
    # Symbol 0 is empty by definition. GLOBAL FUNC, visible, in some section.
    symbols = bytes(struct.calcsize(_SYMBOL))
    symbols += struct.pack(_SYMBOL, text(b"atexit"), 0x12, 0, 1, code_at, len(_RETURN_0))
    hash_at = symbols_at + len(symbols)
    table = struct.pack("<5I", 1, 2, 1, 0, 0)  # one bucket, two symbols, one chain
    dynamic_at = hash_at + len(table) + 4
    entries = [
        (_NEEDED, text(GLIBC)),
        (_SONAME, text(NAME)),
        (_HASH, hash_at),
        (_SYMTAB, symbols_at),
        (_SYMENT, struct.calcsize(_SYMBOL)),
        (_STRSZ, len(strings)),
        (_STRTAB, dynamic_at + 8 * 16),
        (0, 0),
    ]
    dynamic = b"".join(struct.pack("<QQ", *entry) for entry in entries)
    size = dynamic_at + len(dynamic) + len(strings)

    # Type, flags, offset, address, length, alignment.
    parts = (
        (_LOAD, _R | _X, 0, 0, size, _PAGE),
        (_LOAD, _R | _W, 0, _PAGE, size, _PAGE),
        (_DYNAMIC, _R | _W, dynamic_at, _PAGE + dynamic_at, len(dynamic), 8),
        (_STACK, _R | _W, 0, 0, 0, 16),
    )
    segments = b"".join(
        struct.pack(_SEGMENT, kind, flags, at, address, address, length, length, align)
        for kind, flags, at, address, length, align in parts
    )
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")  # 64 bits, little-endian
    header = struct.pack(
        _HEADER, ident, 3, _X86_64, 1, 0, start, 0, 0, start, segment_size, len(parts), 0, 0, 0
    )
    return b"".join(
        (
            header,
            segments,
            _RETURN_0.ljust(16, b"\0"),
            symbols,
            table.ljust(24, b"\0"),
            dynamic,
            strings,
        )
    )


def prepare(image: bytes, folder: Path) -> Path | None:
    """The substitute, written to ``folder``, if ``image`` needs it on this machine."""
    if platform.libc_ver()[0] != "glibc" or os.uname().machine != MACHINE or not wants(image):
        return None
    file = folder / NAME.decode()
    file.write_bytes(substitute())
    return file
