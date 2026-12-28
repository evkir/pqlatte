"""Find the TLS and SSH services that a scope covers.

Two steps, kept apart. Collecting names connects to no target: they come from the scope
file, from a list the operator has, from DNS and, only on request, from the public
certificate logs. Probing then connects to each name that the scope allows, on the ports
the scope lists, and sees what answers. It sends what a normal client sends.

The scope decides about every name and address before anything is sent there. A name that a
list, a log or a certificate brings up is tested only if the scope covers it.
"""

import ipaddress
import json
import re
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from itertools import islice

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import __version__, pki, targets
from pqlatte.audit import AuditLog
from pqlatte.builtin_packs import tls_x509
from pqlatte.engines import StartTlsUnavailable, TargetBlocked
from pqlatte.engines.openssl import CertificateEngine, OpenSSLEngine
from pqlatte.formats import Document
from pqlatte.limits import RateLimiter
from pqlatte.report import ScopeRef
from pqlatte.scope import Activity, LoadedScope, Lookup, Resolver, Scope, ScopeError, resolve

MAX_HOSTS = 256
# How long to wait for a server that speaks first. A server that waits for the client costs
# this much time, so ports that usually have TLS are asked for TLS first. Mail servers make
# clients wait on purpose, Postfix's postscreen for 6 seconds.
GREETING_S = 1.5
_SLOW_GREETING_S = 8.0
_SPEAK_FIRST_PORTS = frozenset({21, 22, 25, 110, 143, 587, 3306})
TLS_PORTS = frozenset({443, 465, 636, 853, 990, 993, 995, 5061, 5671, 6443, 8443, 8883, 9443})
# Where the scope says ports = "any".
COMMON_PORTS = tuple(sorted({*TLS_PORTS, *targets.STARTTLS_PORTS.values(), 22, 587}))
# Servers that wait for the client in plain text can only be told by their port. They are
# asked in their protocol only: PostgreSQL 17 also takes TLS from the start, older ones do not.
_SILENT = {389: "ldap", 5432: "postgres"}
# Tried where the scope covers all subdomains. A name counts only if DNS knows it.
LIKELY = (
    *("www", "app", "api", "portal", "login", "auth", "sso", "id", "vpn", "remote", "gateway"),
    *("mail", "smtp", "imap", "mx", "webmail", "ldap", "db", "git", "ssh"),
)
CT_LOG = "https://crt.sh/?q={query}&output=json&exclude=expired"
_CT_TIMEOUT_S = 60.0
_CT_BYTES = 32 << 20
_CT_PAUSES_S = (5.0, 15.0)
# The logs also hold names of people, companies and test certificates.
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_NAME = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")


class Kind(StrEnum):
    TLS = "tls"
    SSH = "ssh"
    PLAIN = "plain"  # known protocol, but it does not offer TLS
    UNKNOWN = "unknown"  # something accepts connections


class Service(BaseModel):
    """Something that accepts connections."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str = Field(description="As `pqlatte scan` takes it.")
    kind: Kind = Field(description="plain: a known protocol that does not offer TLS.")
    source: str = Field(description="Where the name came from.")
    detail: str = Field(default="", description="What the service said about itself.")


class Discovery(Document):
    """What `pqlatte discover --format json` writes."""

    tool: str = Field(default="pqlatte", description="Always pqlatte.")
    tool_version: str = Field(default=__version__, description="Release that wrote the file.")
    started_at: datetime
    finished_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scope: ScopeRef
    hosts: tuple[str, ...] = Field(description="Those that were connected to, or tried.")
    services: tuple[Service, ...] = ()
    not_covered: tuple[str, ...] = Field(
        default=(), description="Names that turned up and that the scope does not allow."
    )
    unresolved: tuple[str, ...] = Field(
        default=(), description="Names from the operator that DNS does not know."
    )
    incomplete: tuple[str, ...] = Field(default=(), description="Why something may be missing.")


# --- names: nothing here connects to a target ------------------------------------


def fetch(url: str) -> bytes:
    """crt.sh is often busy, and answers the next request."""
    for pause in _CT_PAUSES_S:
        try:
            return _fetch(url)
        except OSError as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 429:
                raise  # it understood, and asking again changes nothing
        time.sleep(pause)
    return _fetch(url)


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": f"pqlatte/{__version__}"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=_CT_TIMEOUT_S) as answer:  # noqa: S310 - https
        data: bytes = answer.read(_CT_BYTES + 1)
    if len(data) > _CT_BYTES:
        raise ValueError("the answer is too long")
    return data


def ct_names(domain: str, get: Callable[[str], bytes] = fetch) -> list[str]:
    """Names under ``domain`` in the public certificate logs, as crt.sh lists them."""
    url = CT_LOG.format(query=urllib.parse.quote(f"%.{domain}"))
    rows = json.loads(get(url))
    if not isinstance(rows, list):
        raise ValueError("the answer is not a list")
    found = {n for row in rows for n in str(row["name_value"]).lower().splitlines()}
    return sorted(n for n in found if _HOST_NAME.fullmatch(n))


def read_names(text: str) -> list[str]:
    """One name per line, as subfinder and others write them; ``#`` starts a comment."""
    lines = (line.partition("#")[0].strip() for line in text.splitlines())
    return [line.lower().removesuffix(".") for line in lines if line]


def _listed(scope: Scope) -> Iterator[str]:
    """What the scope itself names, networks as their single addresses."""
    for entry in scope.target:
        if "/" not in entry.host:
            yield entry.host
            continue
        net = ipaddress.ip_network(entry.host)
        yield from map(str, net.hosts())


def _zones(scope: Scope) -> list[str]:
    return [t.host for t in scope.target if t.subdomains]


def _guesses(zone: str, lookup: Resolver) -> list[str]:
    """Likely names that DNS knows. None if DNS knows every name, real or not."""
    if _known(f"pqlatte-{secrets.token_hex(8)}.{zone}", lookup):
        return []
    return [name for name in (f"{x}.{zone}" for x in LIKELY) if _known(name, lookup)]


def _known(name: str, lookup: Resolver) -> bool:
    try:
        return bool(lookup(name))
    except (OSError, UnicodeError):
        return False


# --- probing ---------------------------------------------------------------------


_SPEAKS_FIRST = (("SSH-", "ssh"), ("* OK", "imap"), ("+OK", "pop3"))


def read_greeting(data: bytes, port: int) -> str | None:
    """The protocol of a server that speaks first."""
    text = data.decode("latin-1")
    for start, protocol in _SPEAKS_FIRST:
        if text.startswith(start):
            return protocol
    if text.startswith(("220 ", "220-")):  # mail or FTP; most say which
        line = text.partition("\n")[0].upper()
        if "SMTP" in line or port in {25, 587}:
            return "smtp"
        return "ftp" if "FTP" in line or port == targets.STARTTLS_PORTS["ftp"] else None
    # Packet number 0 and protocol version 10, or an error such as "Host is blocked".
    return "mysql" if len(data) > 4 and data[3] == 0 and data[4] in {0x0A, 0xFF} else None


def _first_line(data: bytes) -> str:
    line = data.decode("latin-1").partition("\n")[0]
    return re.sub(r"[^\x20-\x7e]", ".", line.strip())[:80]


@dataclass(frozen=True)
class _Found:
    kind: Kind
    detail: str
    protocol: str | None = None  # to ask for TLS in
    names: tuple[str, ...] = ()  # in the certificate


@dataclass
class _Prober:
    engine: CertificateEngine
    limiter: RateLimiter
    timeout_s: float

    def _greeting(self, addresses: Iterable[str], port: int) -> bytes | None:
        """What the server says first, maybe nothing. None if nobody listens."""
        for address in addresses:
            self.limiter.acquire()
            try:
                with socket.create_connection((address, port), self.timeout_s) as conn:
                    conn.settimeout(_SLOW_GREETING_S if port in _SPEAK_FIRST_PORTS else GREETING_S)
                    try:
                        return conn.recv(512)
                    except OSError:
                        return b""
            except OSError:
                continue
        return None

    def _tls(self, host: str, port: int, protocol: str | None = None) -> _Found | None:
        """A handshake as a tolerant client makes it. None if this is not TLS."""
        self.limiter.acquire()
        self.engine.starttls = protocol
        sigalgs = tuple(s for names in tls_x509.PROFILES.values() for s in names)
        seen = self.engine.certificates(host, port, sigalgs, self.timeout_s)
        if not seen.ok and not seen.peer_alert:
            return None
        detail = seen.version or f"refused this client ({seen.peer_alert})"
        return _Found(Kind.TLS, detail, protocol, _certificate_names(seen.pems))

    def probe(
        self, host: str, addresses: tuple[str, ...], port: int, may_disturb: bool
    ) -> _Found | None:
        """What listens on the port; None if nothing does.

        ``addresses``: where the name leads; empty if ``host`` is an address itself.
        """
        self.engine.addresses = addresses
        if port in TLS_PORTS and (found := self._tls(host, port)):
            return found
        greeting = self._greeting(addresses or (host,), port)
        if greeting is None:
            return None
        direct = not greeting and port not in TLS_PORTS and port not in _SILENT
        if direct and (found := self._tls(host, port)):
            return found
        protocol = read_greeting(greeting, port) if greeting else _SILENT.get(port)
        if protocol is None or protocol == "ssh":
            kind = Kind.SSH if protocol else Kind.UNKNOWN
            return _Found(kind, _first_line(greeting) or "says nothing")
        return self._ask(host, port, protocol, bool(greeting), may_disturb)

    def _ask(self, host: str, port: int, protocol: str, certain: bool, may_disturb: bool) -> _Found:
        """Whether a server of this protocol offers TLS. ``certain``: it said what it is."""
        if protocol in targets.DISTURBED and not may_disturb:
            why = "not asked for TLS: that needs a scope that allows active"
            return _Found(Kind.UNKNOWN, why, protocol)
        try:
            found = self._tls(host, port, protocol)
        except (StartTlsUnavailable, TargetBlocked) as exc:
            return _Found(Kind.PLAIN if certain else Kind.UNKNOWN, str(exc), protocol)
        return found or _Found(Kind.UNKNOWN, "asked for TLS, no handshake", protocol)


def _certificate_names(pems: tuple[str, ...]) -> tuple[str, ...]:
    if not pems:
        return ()
    try:
        names = pki.describe(pki.load_chain(pems[:1])[0]).names
    except ValueError:
        return ()
    return tuple(n.lower() for n in names if "*" not in n)


def _target(host: str, port: int, protocol: str | None) -> str:
    where = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"{protocol}://{where}" if protocol else where


# --- the whole -------------------------------------------------------------------


class _Queue:
    """Hosts to look at, each once, with the first source that named it."""

    def __init__(self, scope: Scope, lookup: Lookup, max_hosts: int) -> None:
        self._scope, self._lookup, self._max = scope, lookup, max_hosts
        self._source: dict[str, str] = {}
        self._waiting: deque[str] = deque()
        self.hosts: list[str] = []
        self.not_covered: dict[str, None] = {}
        self.unresolved: dict[str, None] = {}
        self.cut = False

    def add(self, host: str, source: str, *, report_unknown: bool = False) -> None:
        if host in self._source or host in self.not_covered or host in self.unresolved:
            return
        # Before the lookup: nothing is asked about a name that is none of our business.
        if not self._scope.ports_for(host, COMMON_PORTS):
            self.not_covered[host] = None
            return
        if not _known(host, self._lookup):
            if report_unknown:
                self.unresolved[host] = None
            return
        if len(self._source) >= self._max:
            self.cut = True
            return
        self._source[host] = source
        self._waiting.append(host)

    def __iter__(self) -> Iterator[tuple[str, str]]:
        while self._waiting:
            host = self._waiting.popleft()
            self.hosts.append(host)
            yield host, self._source[host]


def _ask_certificate_logs(
    zones: list[str], queue: _Queue, log: AuditLog, get: Callable[[str], bytes]
) -> list[str]:
    """Add what the logs know. Returns what went wrong."""
    problems = []
    for zone in zones:
        log.write("certificate_log_asked", service="crt.sh", domain=zone)
        try:
            for name in ct_names(zone, get):
                queue.add(name, "certificate log")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"crt.sh gave no list for {zone}: {exc}")
    return problems


def _probe_all(
    scope: Scope, queue: _Queue, lookup: Lookup, prober: _Prober, log: AuditLog
) -> Iterator[Service]:
    for host, source in queue:
        before = prober.limiter.count
        log.write("probe_started", host=host, addresses=lookup.seen(host))
        for port in scope.ports_for(host, COMMON_PORTS):
            if scope.refusal(host, port, Activity.DISCOVERY, lookup):
                queue.not_covered.setdefault(host)  # it has an excluded address
                continue
            active = scope.refusal(host, port, Activity.ACTIVE, lookup) is None
            found = prober.probe(host, lookup.seen(host), port, active)
            if found is None:
                continue
            for name in found.names:
                queue.add(name, f"certificate of {host}")
            target = _target(host, port, found.protocol)
            yield Service(target=target, kind=found.kind, source=source, detail=found.detail)
        log.write("probe_finished", host=host, connections=prober.limiter.count - before)


def discover(  # noqa: PLR0913 - the options of the command
    scope: LoadedScope,
    names: Iterable[str] = (),
    *,
    guess: bool = True,
    ct: bool = False,
    max_hosts: int = MAX_HOSTS,
    timeout_s: float = 5.0,
    engine_factory: Callable[[], CertificateEngine] = OpenSSLEngine,
    resolver: Resolver = resolve,
    get: Callable[[str], bytes] = fetch,
) -> Discovery:
    """Everything the scope covers that answers with TLS, STARTTLS or SSH.

    Raises ScopeError if the scope has expired, OSError if the audit log cannot be written.
    """
    started = datetime.now(UTC)
    rules = scope.scope
    engine = engine_factory()
    lookup = Lookup(resolver)
    queue = _Queue(rules, lookup, max_hosts)
    with AuditLog(scope.audit_path) as log:
        log.write(
            "discovery_requested",
            tool_version=__version__,
            scope=rules.name,
            scope_file=str(scope.path.resolve()),
            scope_sha256=scope.sha256,
        )
        if reason := rules.expired():
            log.write("refused", reason=reason)
            raise ScopeError(reason)
        # One more than fits, so that a cut is noticed and a /8 is not walked to its end.
        for host in islice(_listed(rules), max_hosts + 1):
            queue.add(host, "scope", report_unknown=True)
        for name in names:
            queue.add(name, "list", report_unknown=True)
        zones = _zones(rules)
        incomplete = _ask_certificate_logs(zones, queue, log, get) if ct else []
        for name in (n for zone in zones if guess for n in _guesses(zone, lookup)):
            queue.add(name, "guess")
        prober = _Prober(engine, RateLimiter(rules.connections_per_minute), timeout_s)
        services = tuple(_probe_all(rules, queue, lookup, prober, log))
        log.write("discovery_finished", services=len(services), connections=prober.limiter.count)
    if queue.cut:
        incomplete.append(f"stopped at {max_hosts} hosts, see --max-hosts")
    return Discovery(
        started_at=started,
        scope=ScopeRef(name=rules.name, sha256=scope.sha256),
        hosts=tuple(queue.hosts),
        services=services,
        not_covered=tuple(queue.not_covered),
        unresolved=tuple(queue.unresolved),
        incomplete=tuple(incomplete),
    )
