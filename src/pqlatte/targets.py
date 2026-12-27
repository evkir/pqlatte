"""Target strings.

Network targets: ``host``, ``host:port``, ``[v6]:port`` or a bare IPv6. A protocol in
front, as in ``smtp://host:25``, says that the connection begins without TLS and
that TLS is asked for in that protocol (STARTTLS).
Client targets: ``client:<address>:<port>`` names an endpoint to listen on, for
a pack that tests whoever connects to it rather than a server it reaches. The
address is taken literally, never resolved, and the scope file has to allow it.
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
CLIENT_PREFIX = "client:"
# Protocols that switch to TLS on request, and their usual port.
STARTTLS_PORTS = {
    "ftp": 21,
    "imap": 143,
    "ldap": 389,
    "mysql": 3306,
    "pop3": 110,
    "postgres": 5432,
    "smtp": 25,
}

# MariaDB 12 shut out our address after about 100 connections that ended without a login
# (max_connect_errors). MySQL documents the same, MySQL 9.7 did not do it in our test. It
# hits whatever else connects from there, so a scan has to be allowed as active.
DISTURBED = frozenset({"mysql"})


def is_client(target: str) -> bool:
    return target.startswith(CLIENT_PREFIX)


def client_bind(target: str, default_port: int) -> tuple[str, int]:
    """Address and port a listening pack binds, from a ``client:`` target."""
    if not is_client(target):
        raise ValueError(f"not a client target: {target}")
    rest = target[len(CLIENT_PREFIX) :]
    if not rest:
        raise ValueError("a client target needs an address to listen on")
    return parse_target(rest, default_port)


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


def starttls(target: str) -> str | None:
    """The protocol in which this target has to be asked for TLS, if any."""
    protocol, sep, _ = target.partition("://")
    return protocol if sep else None


def parse_target(target: str, default_port: int) -> tuple[str, int]:
    """Host and port. A STARTTLS protocol has a default port of its own."""
    protocol = starttls(target)
    if protocol is not None:
        if protocol not in STARTTLS_PORTS:
            known = ", ".join(STARTTLS_PORTS)
            raise ValueError(f"unknown protocol in target: {target!r} (known: {known})")
        rest = target.partition("://")[2]
        if set("/@?#") & set(rest):
            raise ValueError(f"bad target: {target!r} (only a host and a port may follow ://)")
        return parse_target(rest, STARTTLS_PORTS[protocol])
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
