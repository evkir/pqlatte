"""Thin wrapper that runs tlsfuzzer's test-tls13-mlkem.py unchanged.

tlsfuzzer is GPLv2; this file is a derivative and is GPLv2 too. It lives only
in the lab image, never in the Apache-licensed package. It does not touch how
tlsfuzzer builds or mutates key shares. It adds two benign, standard things the
upstream script leaves out:

* transport over IPv4 or IPv6 (the script's Connect is AF_INET only);
* a Server Name Indication extension on every ClientHello, from ``--sni NAME``,
  so a server that selects its certificate and config by SNI (any CDN) answers
  the real virtual host instead of a default.

``--sni`` is stripped here before the upstream script parses its own options.
Everything else is passed through untouched.
"""

import runpy
import socket
import sys

SCRIPT = "/opt/tlsfuzzer/scripts/test-tls13-mlkem.py"


def _take_sni(argv: list[str]) -> str | None:
    """Remove ``--sni NAME`` (or ``--sni=NAME``) from argv and return NAME."""
    out: list[str] = []
    sni: str | None = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--sni":
            sni = argv[i + 1]
            i += 2
            continue
        if a.startswith("--sni="):
            sni = a[len("--sni=") :]
            i += 1
            continue
        out.append(a)
        i += 1
    argv[:] = out
    return sni


def _patch_connect() -> None:
    """Resolve the host for both address families instead of AF_INET only."""
    from tlsfuzzer import messages as M

    def process(self, state):  # a tlsfuzzer Command.process override
        last: OSError | None = None
        sock = None
        for family, stype, proto, _canon, addr in socket.getaddrinfo(
            self.hostname, self.port, type=socket.SOCK_STREAM
        ):
            try:
                sock = socket.socket(family, stype, proto)
                sock.settimeout(self.timeout)
                sock.connect(addr)
                break
            except OSError as exc:
                last = exc
                if sock is not None:
                    sock.close()
                sock = None
        if sock is None:
            raise last or OSError(f"cannot resolve {self.hostname!r}")
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        buffered = M.BufferedSocket(sock)
        defr = M.Defragmenter()
        defr.add_static_size(M.ContentType.alert, 2)
        defr.add_static_size(M.ContentType.change_cipher_spec, 1)
        defr.add_dynamic_size(M.ContentType.handshake, 1, 3)
        state.msg_sock = M.MessageSocket(buffered, defr)
        state.msg_sock.version = self.version

    M.Connect.process = process


def _patch_sni(name: str) -> None:
    """Add an SNI extension to every ClientHello that does not already carry one."""
    from tlsfuzzer import messages as M
    from tlslite.constants import ExtensionType
    from tlslite.extensions import SNIExtension

    original = M.ClientHelloGenerator.__init__
    host = bytearray(name, "ascii")

    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        ext = self.extensions
        if isinstance(ext, dict) and ExtensionType.server_name not in ext:
            ext[ExtensionType.server_name] = SNIExtension().create(hostNames=[host])

    M.ClientHelloGenerator.__init__ = __init__


def main() -> None:
    argv = sys.argv[1:]
    sni = _take_sni(argv)
    _patch_connect()
    if sni:
        _patch_sni(sni)
    sys.argv = [SCRIPT, *argv]
    runpy.run_path(SCRIPT, run_name="__main__")


if __name__ == "__main__":
    main()
