"""Scope: which targets the operator is authorized to test, and how.

A scope is a TOML file. Nothing is authorized unless it is listed: no
wildcards, no subdomains unless ``subdomains = true``, no ports unless listed
(or ``ports = "any"``), and no active testing unless ``allow`` says so.

    version = 1
    name = "ACME staging, December"
    exclude = ["10.0.0.5"]

    [[target]]
    host = "staging.example.com"
    ports = [443]
    allow = ["discovery"]

``host`` is a name, an IP address or a CIDR network. ``exclude`` wins over
every target. An excluded name covers its subdomains and the addresses it
resolves to, but not the addresses of its subdomains, which nobody can list.
"""

import hashlib
import ipaddress
import re
import socket
import tomllib
from collections.abc import Callable
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type Resolver = Callable[[str], list[str]]

DEFAULT_AUDIT_LOG = "pqlatte-audit.jsonl"
DEFAULT_CONNECTIONS_PER_MINUTE = 60

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
# inet_aton reads "127.1" and "0x7f000001" as addresses, so a name may not end like one.
_NUMERIC = re.compile(r"^(\d+|0x[0-9a-f]*)$")


class ScopeError(ValueError):
    """The scope file is unusable, or a target is not authorized by it."""


class Activity(StrEnum):
    """What a pack does to a network target.

    Both connect to it. Discovery sends only what a normal client sends.
    Active sends malformed or hostile input and may disturb the service.
    """

    DISCOVERY = "discovery"
    ACTIVE = "active"


def _network(host: str) -> Network | None:
    """The network an address or CIDR stands for, or None if ``host`` is a name."""
    try:
        net = ipaddress.ip_network(host)
    except ValueError:
        if "/" in host:  # a typo in a network, or host bits set: never a name
            raise ValueError(f"bad network: {host!r}") from None
        return None
    mapped = net.network_address.ipv4_mapped if net.version == 6 else None
    if mapped is not None and net.prefixlen >= 96:
        return ipaddress.IPv4Network((mapped, net.prefixlen - 96))
    return net


def _name(host: str) -> str:
    """A normalised DNS name. Refuses wildcards and address look-alikes."""
    if "*" in host:
        raise ValueError(f"wildcards are not supported: {host!r} (use subdomains = true)")
    name = host.lower().removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError(f"bad host name: {host!r} (write international names in punycode)")
    if _NUMERIC.fullmatch(labels[-1]):
        raise ValueError(f"bad host name: {host!r} (write addresses in full)")
    return name


def _canonical(host: str) -> str:
    net = _network(host)
    return _name(host) if net is None else str(net)


def _single_host(host: str) -> str:
    if "/" in host:
        raise ValueError(f"not a single host: {host!r}")
    return _canonical(host)


def _inside(inner: Network, outer: Network) -> bool:
    if isinstance(inner, ipaddress.IPv4Network):
        return isinstance(outer, ipaddress.IPv4Network) and inner.subnet_of(outer)
    return isinstance(outer, ipaddress.IPv6Network) and inner.subnet_of(outer)


def _covers(entry: str, host: str, subdomains: bool) -> bool:
    """Whether a canonical scope entry covers a canonical host."""
    entry_net, host_net = _network(entry), _network(host)
    if entry_net is not None and host_net is not None:
        return _inside(host_net, entry_net)
    if entry_net is not None or host_net is not None:
        return False
    return host == entry or (subdomains and host.endswith(f".{entry}"))


def resolve(host: str) -> list[str]:
    """The addresses of ``host``, best first."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]).partition("%")[0] for info in infos))


class Lookup:
    """A resolver that asks once per name.

    DNS may answer the next question differently, so the addresses that were
    checked have to be the ones the scan connects to.
    """

    def __init__(self, resolver: Resolver = resolve) -> None:
        self._resolver = resolver
        self._found: dict[str, list[str]] = {}

    def __call__(self, host: str) -> list[str]:
        if host not in self._found:
            self._found[host] = self._resolver(host)
        return self._found[host]

    def seen(self, host: str) -> tuple[str, ...]:
        """What was found for ``host``; nothing if nobody had to ask."""
        return tuple(self._found.get(_canonical(host), ()))


Port = Annotated[int, Field(ge=1, le=65535, strict=True)]


class ScopeTarget(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str
    ports: Annotated[tuple[Port, ...], Field(min_length=1)] | Literal["any"]
    allow: frozenset[Activity] = Field(default=frozenset({Activity.DISCOVERY}), min_length=1)
    subdomains: Annotated[bool, Field(strict=True)] = False

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return _canonical(v)

    @model_validator(mode="after")
    def _limits(self) -> Self:
        net = _network(self.host)
        if net is not None and net.prefixlen == 0:
            raise ValueError("a scope cannot cover the whole Internet")
        if self.subdomains and net is not None:
            raise ValueError("subdomains needs a host name, not an address")
        if self.subdomains and "." not in self.host:
            raise ValueError(f"subdomains of a top-level name are refused: {self.host!r}")
        return self


class Scope(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    name: str = Field(min_length=1)
    expires: date | None = None  # last day the authorization is valid
    target: tuple[ScopeTarget, ...] = Field(min_length=1)
    exclude: tuple[str, ...] = ()
    connections_per_minute: int = Field(
        default=DEFAULT_CONNECTIONS_PER_MINUTE, ge=1, le=60_000, strict=True
    )
    audit_log: str = Field(default=DEFAULT_AUDIT_LOG, min_length=1)

    @field_validator("exclude")
    @classmethod
    def _exclude(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_canonical(x) for x in v)

    def expired(self, today: date | None = None) -> str | None:
        """Why nothing is authorized any more, or None."""
        if self.expires is not None and (today or date.today()) > self.expires:
            return f"the scope expired on {self.expires}"
        return None

    def ports_for(self, host: str, any_port: tuple[int, ...] = ()) -> tuple[int, ...]:
        """The ports where discovery is allowed on ``host``; ``any_port`` stands for "any".

        Empty if the host is not covered or excluded. refusal() still has to agree: it also
        compares names with addresses, for which it asks DNS.
        """
        try:
            wanted = _single_host(host)
        except ValueError:
            return ()
        if any(_covers(x, wanted, subdomains=True) for x in self.exclude):
            return ()
        ports: set[int] = set()
        for entry in self.target:
            if Activity.DISCOVERY in entry.allow and _covers(entry.host, wanted, entry.subdomains):
                ports.update(any_port if entry.ports == "any" else entry.ports)
        return tuple(sorted(ports))

    def refusal(
        self,
        host: str,
        port: int,
        activity: Activity,
        resolver: Resolver = resolve,
        today: date | None = None,
    ) -> str | None:
        """Why this test is not authorized, or None if it is.

        One target entry has to allow the host, the port and the activity
        together. Names are looked up only once the target is authorized, and
        only to compare names with addresses across target and exclusions.
        """
        if reason := self.expired(today):
            return reason
        try:
            wanted = _single_host(host)
        except ValueError as exc:
            return str(exc)
        if any(_covers(x, wanted, subdomains=True) for x in self.exclude):
            return f"{host} is excluded"
        reason = self._not_allowed(host, wanted, port, activity)
        if reason is not None:
            return reason
        if _network(wanted) is None:
            return self._excluded_address(wanted, resolver)
        return self._excluded_name(host, wanted, resolver)

    def _not_allowed(self, host: str, wanted: str, port: int, activity: Activity) -> str | None:
        entries = [t for t in self.target if _covers(t.host, wanted, t.subdomains)]
        if not entries:
            return f"{host} is not listed"
        entries = [t for t in entries if t.ports == "any" or port in t.ports]
        if not entries:
            return f"port {port} is not listed for {host}"
        if not any(activity in t.allow for t in entries):
            return f"{activity.value} testing is not allowed for {host}:{port}"
        return None

    def _excluded_address(self, host: str, resolver: Resolver) -> str | None:
        networks = [x for x in self.exclude if _network(x) is not None]
        if not networks:
            return None
        try:
            addresses = resolver(host)
        except OSError as exc:
            return f"{host} does not resolve, so excluded addresses cannot be checked ({exc})"
        for address in addresses:
            if any(_covers(x, _canonical(address), subdomains=False) for x in networks):
                return f"{host} resolves to excluded address {address}"
        return None

    def _excluded_name(self, host: str, address: str, resolver: Resolver) -> str | None:
        """The same question the other way round: ``host`` is an address."""
        for name in (x for x in self.exclude if _network(x) is None):
            try:
                found = {_canonical(a) for a in resolver(name)}
            except OSError as exc:
                return f"excluded {name} does not resolve, exclude its address instead ({exc})"
            if address in found:
                return f"{host} is an address of excluded {name}"
        return None


class LoadedScope(BaseModel):
    """A scope with the file it came from."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scope: Scope
    path: Path
    sha256: str

    @property
    def audit_path(self) -> Path:
        """Relative audit paths start at the scope file, not at the current directory."""
        return self.path.parent / self.scope.audit_log


def explain(exc: ValidationError, root: str) -> str:
    """What is wrong in a file, by field; ``root`` names the file as a whole."""
    return "; ".join(
        f"{'.'.join(map(str, e['loc'])) or root}: {e['msg'].removeprefix('Value error, ')}"
        for e in exc.errors()
    )


def load_scope(path: Path) -> LoadedScope:
    try:
        raw = path.read_bytes()
        scope = Scope.model_validate(tomllib.loads(raw.decode("utf-8")))
    except OSError as exc:
        raise ScopeError(f"cannot read scope file {path}: {exc.strerror}") from None
    except ValidationError as exc:
        raise ScopeError(f"bad scope file {path}: {explain(exc, 'scope')}") from None
    except ValueError as exc:  # TOML syntax or encoding
        raise ScopeError(f"bad scope file {path}: {exc}") from None
    return LoadedScope(scope=scope, path=path, sha256=hashlib.sha256(raw).hexdigest())
