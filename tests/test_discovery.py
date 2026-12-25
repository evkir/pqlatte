"""Discovery against real sockets on this machine, a made-up DNS and a made-up engine."""

import json
import socket
import threading
import urllib.error
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import date
from email.message import Message
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from pqlatte import discovery
from pqlatte.discovery import Kind, ct_names, discover, read_greeting, read_names
from pqlatte.engines import StartTlsUnavailable
from pqlatte.engines.openssl import PeerCertificates
from pqlatte.scope import LoadedScope, Scope, ScopeError
from tests.fixtures.certs import issue, pem

NOTHING = PeerCertificates(False, None, None, (), None, "wrong version number")
TLS13 = PeerCertificates(True, "TLSv1.3", None, (), None, None)
HERE = "127.0.0.1"


class FakeEngine:
    """Knows by port what a handshake gives. Port -> answer, or by (protocol, port)."""

    name = "fake"

    def __init__(self, answers: dict[Any, PeerCertificates | Exception]) -> None:
        self.answers = answers
        self.asked: list[tuple[str, int, str | None]] = []
        self.addresses: tuple[str, ...] = ()
        self.starttls: str | None = None

    def itself(self) -> "FakeEngine":
        return self

    def certificates(
        self, host: str, port: int, sigalgs: tuple[str, ...], timeout_s: float
    ) -> PeerCertificates:
        self.asked.append((host, port, self.starttls))
        answer = self.answers.get((self.starttls, port) if self.starttls else port, NOTHING)
        if isinstance(answer, Exception):
            raise answer
        return answer


@contextmanager
def server(greeting: bytes = b"") -> Iterator[int]:
    """Says ``greeting`` to everyone and then waits for the client to leave."""
    with socket.create_server((HERE, 0)) as listener:

        def serve() -> None:
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with conn:
                    conn.sendall(greeting)
                    try:
                        conn.recv(1)
                    except OSError:
                        continue

        threading.Thread(target=serve, daemon=True).start()
        try:
            yield listener.getsockname()[1]
        finally:
            listener.shutdown(socket.SHUT_RDWR)


def closed_port() -> int:
    with socket.create_server((HERE, 0)) as listener:
        port: int = listener.getsockname()[1]
    return port


def scope_of(tmp_path: Path, *entries: dict[str, Any], **more: Any) -> LoadedScope:
    raw = {"version": 1, "name": "t", "target": entries, "connections_per_minute": 60_000, **more}
    return LoadedScope(
        scope=Scope.model_validate(raw), path=tmp_path / "scope.toml", sha256="0" * 64
    )


def dns(**known: str) -> Callable[[str], list[str]]:
    names = {k.replace("_", "."): [v] for k, v in known.items()}

    def look(host: str) -> list[str]:
        if host in names:
            return names[host]
        if host.replace(".", "").isdigit():
            return [host]
        raise socket.gaierror("no such name")

    return look


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "GREETING_S", 0.05)


@pytest.mark.parametrize(
    ("data", "port", "protocol"),
    [
        (b"SSH-2.0-OpenSSH_10.6\r\n", 2222, "ssh"),
        (b"220 mx.test ESMTP Postfix\r\n", 2525, "smtp"),
        (b"220-mx.test\r\n220 ready", 587, "smtp"),
        (b"220 (vsFTPd 3.0.5)\r\n", 2121, "ftp"),
        (b"220 ready\r\n", 21, "ftp"),
        (b"220 ready\r\n", 2121, None),
        (b"* OK [CAPABILITY] ready\r\n", 1143, "imap"),
        (b"+OK ready\r\n", 1110, "pop3"),
        (b"\x4a\x00\x00\x00\x0a9.7.4\x00", 3306, "mysql"),
        (b"\x45\x00\x00\x00\xff\x6a\x04Host is blocked", 3306, "mysql"),
        (b"HTTP/1.1 400 Bad Request\r\n", 80, None),
        (b"abc", 1, None),
    ],
)
def test_greetings(data: bytes, port: int, protocol: str | None) -> None:
    assert read_greeting(data, port) == protocol


def test_what_listens_is_named(tmp_path: Path) -> None:
    with (
        server(b"SSH-2.0-x\x1b[2J\r\n") as ssh,
        server() as tls,
        server(b"220 h ESMTP\r\n") as smtp,
        server(b"* OK hi\r\n") as imap,
        server(b"hello\r\n") as odd,
        server() as mute,
    ):
        ports = [ssh, tls, smtp, imap, odd, mute, closed_port()]
        engine = FakeEngine(
            {
                tls: TLS13,
                ("smtp", smtp): PeerCertificates(False, None, None, (), "handshake_failure", None),
                ("imap", imap): StartTlsUnavailable("the server does not announce STARTTLS"),
            }
        )
        scope = scope_of(tmp_path, {"host": HERE, "ports": ports})
        found = discover(scope, engine_factory=lambda: engine)
    seen = {s.target: (s.kind, s.detail) for s in found.services}
    assert seen == {
        f"{HERE}:{ssh}": (Kind.SSH, "SSH-2.0-x.[2J"),
        f"{HERE}:{tls}": (Kind.TLS, "TLSv1.3"),
        f"smtp://{HERE}:{smtp}": (Kind.TLS, "refused this client (handshake_failure)"),
        f"imap://{HERE}:{imap}": (Kind.PLAIN, "the server does not announce STARTTLS"),
        f"{HERE}:{odd}": (Kind.UNKNOWN, "hello"),
        f"{HERE}:{mute}": (Kind.UNKNOWN, "says nothing"),
    }
    # Whoever spoke first is not sent a ClientHello.
    assert {p for _, p, starttls in engine.asked if starttls is None} == {tls, mute}
    assert (found.hosts, found.incomplete) == ((HERE,), ())


def test_ports_that_have_tls_are_asked_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with server(b"* OK hi\r\n") as port:
        monkeypatch.setattr(discovery, "TLS_PORTS", frozenset({port}))
        engine = FakeEngine({port: TLS13})
        scope = scope_of(tmp_path, {"host": HERE, "ports": [port]})
        (service,) = discover(scope, engine_factory=lambda: engine).services
        assert service.kind is Kind.TLS
        # And if it does not have TLS after all, it is told by its greeting.
        engine = FakeEngine({("imap", port): TLS13})
        (service,) = discover(scope, engine_factory=lambda: engine).services
        assert service.target == f"imap://{HERE}:{port}"


def test_postgres_is_asked_in_its_protocol(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with server() as port:
        monkeypatch.setattr(discovery, "_SILENT", {port: "postgres"})
        engine = FakeEngine({port: TLS13, ("postgres", port): TLS13})
        scope = scope_of(tmp_path, {"host": HERE, "ports": [port]})
        (service,) = discover(scope, engine_factory=lambda: engine).services
    assert service.target == f"postgres://{HERE}:{port}"
    assert engine.asked == [(HERE, port, "postgres")]


def test_mysql_is_asked_for_tls_only_if_active_is_allowed(tmp_path: Path) -> None:
    with server(b"\x4a\x00\x00\x00\x0a9.7.4\x00") as port:
        for allow, kind in ((["discovery"], Kind.UNKNOWN), (["discovery", "active"], Kind.TLS)):
            engine = FakeEngine({("mysql", port): TLS13})
            scope = scope_of(tmp_path, {"host": HERE, "ports": [port], "allow": allow})
            (service,) = discover(scope, engine_factory=engine.itself).services
            assert (service.target, service.kind) == (f"mysql://{HERE}:{port}", kind)
            assert bool(engine.asked) is (kind is Kind.TLS)


# --- names -----------------------------------------------------------------------


def test_only_names_the_scope_covers_are_touched(tmp_path: Path) -> None:
    asked: list[str] = []
    known = dns(
        a_test=HERE, www_a_test=HERE, api_a_test=HERE, old_a_test=HERE, b_test=HERE, vip_a_test=HERE
    )

    def resolver(host: str) -> list[str]:
        asked.append(host)
        return known(host)

    with server() as port:
        san = ("API.a.test", "*.a.test", "vip.a.test", "elsewhere.test")
        leaf, _ = issue("a.test", ed25519.Ed25519PrivateKey.generate(), san=san)
        seen = PeerCertificates(True, "TLSv1.3", None, (pem(leaf),), None, None)
        scope = scope_of(
            tmp_path,
            {"host": "a.test", "ports": [port], "subdomains": True},
            {"host": "b.test", "ports": [port]},
            exclude=["old.a.test"],
        )
        found = discover(
            scope,
            ["api.a.test", "x.old.a.test", "sub.b.test", "evil.test", "gone.a.test", "a..b"],
            engine_factory=lambda: FakeEngine({port: seen}),
            resolver=resolver,
        )
    assert {s.target.partition(":")[0]: s.source for s in found.services} == {
        "a.test": "scope",
        "b.test": "scope",
        "api.a.test": "list",
        "www.a.test": "guess",
        "vip.a.test": "certificate of a.test",
    }
    assert found.not_covered == (
        "x.old.a.test",
        "sub.b.test",
        "evil.test",
        "a..b",
        "elsewhere.test",
    )
    assert found.unresolved == ("gone.a.test",)
    assert not {"evil.test", "sub.b.test", "elsewhere.test", "x.old.a.test"} & set(asked)


def test_a_name_that_leads_to_an_excluded_address(tmp_path: Path) -> None:
    with server(b"SSH-2.0-x\r\n") as port:
        scope = scope_of(tmp_path, {"host": "a.test", "ports": [port]}, exclude=["127.0.0.0/8"])
        found = discover(scope, engine_factory=lambda: FakeEngine({}), resolver=dns(a_test=HERE))
    assert (found.services, found.not_covered) == ((), ("a.test",))


def test_no_guesses_where_dns_knows_every_name(tmp_path: Path) -> None:
    scope = scope_of(tmp_path, {"host": "a.test", "ports": [closed_port()], "subdomains": True})
    options: dict[str, Any] = {"engine_factory": lambda: FakeEngine({})}
    assert discover(scope, resolver=lambda _: [HERE], **options).hosts == ("a.test",)
    some = dns(a_test=HERE, vpn_a_test=HERE)
    assert discover(scope, resolver=some, **options).hosts == ("a.test", "vpn.a.test")
    assert discover(scope, resolver=some, guess=False, **options).hosts == ("a.test",)


def test_networks_are_walked_up_to_the_limit(tmp_path: Path) -> None:
    port = closed_port()
    scope = scope_of(tmp_path, {"host": "127.0.0.0/30", "ports": [port]})
    engine = FakeEngine({})
    found = discover(scope, engine_factory=lambda: engine)
    assert found.hosts == ("127.0.0.1", "127.0.0.2")
    big = scope_of(tmp_path, {"host": "127.0.0.0/8", "ports": [port]})
    found = discover(big, max_hosts=3, engine_factory=lambda: engine)
    assert found.hosts == ("127.0.0.1", "127.0.0.2", "127.0.0.3")
    assert found.incomplete == ("stopped at 3 hosts, see --max-hosts",)


def test_any_port_means_the_usual_ones(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "COMMON_PORTS", (closed_port(),))
    log = tmp_path / "pqlatte-audit.jsonl"
    scope = scope_of(tmp_path, {"host": HERE, "ports": "any"})
    discover(scope, engine_factory=lambda: FakeEngine({}))
    events = [json.loads(line) for line in log.read_text().splitlines()]
    assert [e["event"] for e in events] == [
        "discovery_requested",
        "probe_started",
        "probe_finished",
        "discovery_finished",
    ]
    assert events[2]["connections"] == 1


def test_an_expired_scope(tmp_path: Path) -> None:
    scope = scope_of(tmp_path, {"host": HERE, "ports": [1]}, expires=date(2020, 1, 1))
    with pytest.raises(ScopeError, match="expired on 2020-01-01"):
        discover(scope, engine_factory=lambda: FakeEngine({}))


def test_a_list_from_another_tool() -> None:
    text = "# subfinder\nWWW.a.test.\r\n\n api.a.test  # main\n"
    assert read_names(text) == ["www.a.test", "api.a.test"]


CT = [
    {"common_name": "a.test", "name_value": "*.a.test\nA.test\nmail.a.test"},
    {"common_name": "a.test", "name_value": "admin@a.test"},
    {"common_name": "a.test", "name_value": "test intermediate - a.test"},
]


def test_the_certificate_log(tmp_path: Path) -> None:
    urls = []

    def get(url: str) -> bytes:
        urls.append(url)
        return json.dumps(CT).encode()

    assert ct_names("a.test", get) == ["a.test", "mail.a.test"]
    assert urls == ["https://crt.sh/?q=%25.a.test&output=json&exclude=expired"]

    scope = scope_of(tmp_path, {"host": "a.test", "ports": [closed_port()], "subdomains": True})
    options: dict[str, Any] = {
        "engine_factory": lambda: FakeEngine({}),
        "resolver": dns(a_test=HERE, mail_a_test=HERE),
        "guess": False,
        "get": get,
    }
    # Not asked unless the operator says so: it tells a third party about the engagement.
    assert discover(scope, **options).hosts == ("a.test",)
    assert len(urls) == 1
    assert discover(scope, ct=True, **options).hosts == ("a.test", "mail.a.test")
    assert "certificate_log_asked" in scope.audit_path.read_text()


def test_a_busy_log_is_asked_again(monkeypatch: pytest.MonkeyPatch) -> None:
    pauses: list[float] = []
    answers: list[bytes | Exception] = []

    def ask(_: str) -> bytes:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def http(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError("https://crt.sh/", code, "x", Message(), None)

    monkeypatch.setattr(discovery, "_fetch", ask)
    monkeypatch.setattr("time.sleep", pauses.append)
    answers += [http(502), TimeoutError(), b"[]"]
    assert discovery.fetch("https://crt.sh/") == b"[]"
    assert pauses == [5.0, 15.0]

    answers += [http(502), http(429), http(503)]
    with pytest.raises(urllib.error.HTTPError, match="503"):
        discovery.fetch("https://crt.sh/")
    answers += [http(404), b"[]"]
    with pytest.raises(urllib.error.HTTPError, match="404"):
        discovery.fetch("https://crt.sh/")
    assert answers == [b"[]"]


@pytest.mark.parametrize(
    "answer", [b"<html>", b"{}", b'[{"x": 1}]', b"[1]", urllib.error.URLError("502")]
)
def test_a_log_that_does_not_answer(tmp_path: Path, answer: bytes | Exception) -> None:
    def get(_: str) -> bytes:
        if isinstance(answer, Exception):
            raise answer
        return answer

    scope = scope_of(tmp_path, {"host": "a.test", "ports": [closed_port()], "subdomains": True})
    found = discover(
        scope, ct=True, get=get, engine_factory=lambda: FakeEngine({}), resolver=dns(a_test=HERE)
    )
    assert found.hosts == ("a.test",)
    assert found.incomplete[0].startswith("crt.sh gave no list for a.test: ")
