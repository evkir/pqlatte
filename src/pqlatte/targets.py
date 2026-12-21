"""Network target strings: ``host``, ``host:port``, ``[v6]:port`` or a bare IPv6."""

import ipaddress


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
