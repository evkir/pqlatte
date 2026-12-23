"""Target strings.

Network targets: ``host``, ``host:port``, ``[v6]:port`` or a bare IPv6.
Harness targets: a local program that speaks a harness protocol for a library
under test. ``harness:<command>`` tests a KEM (pqlatte.engines.kem_harness),
``sig-harness:<command>`` a signature scheme (pqlatte.engines.sig_harness).
The command is split like a shell would split it but never run by a shell,
and it runs with the caller's privileges, like any command they type.
"""

import ipaddress
import shlex

KEM_PREFIX = "harness:"
SIGNATURE_PREFIX = "sig-harness:"


def is_harness(target: str) -> bool:
    return target.startswith((KEM_PREFIX, SIGNATURE_PREFIX))


def harness_argv(target: str) -> list[str]:
    if not is_harness(target):
        raise ValueError(
            f"not a harness target: {target!r}"
            f" (expected {KEM_PREFIX}<command> or {SIGNATURE_PREFIX}<command>)"
        )
    try:
        argv = shlex.split(target.partition(":")[2])
    except ValueError as exc:
        raise ValueError(f"bad harness command in {target!r}: {exc}") from None
    if not argv:
        raise ValueError(f"empty harness command in {target!r}")
    return argv


def parse_target(target: str, default_port: int) -> tuple[str, int]:
    if target.startswith("["):
        host, sep, rest = target[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"bad target: {target!r}")
        port_s = rest[1:] if rest else ""
    elif target.count(":") > 1:
        try:
            ipaddress.IPv6Address(target)
        except ValueError:
            raise ValueError(f"bad target: {target!r} (bracket IPv6 with a port)") from None
        host, port_s = target, ""
    else:
        host, _, port_s = target.partition(":")
    # A leading dash would reach engine command lines as an option.
    if not host or host.startswith("-") or any(c.isspace() for c in host):
        raise ValueError(f"bad target: {target!r}")
    if not port_s:
        return host, default_port
    if not port_s.isdigit() or not 0 < int(port_s) < 65536:
        raise ValueError(f"bad port in target: {target!r}")
    return host, int(port_s)
