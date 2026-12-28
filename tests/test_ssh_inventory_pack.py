from dataclasses import dataclass, field

import pytest

from pqlatte.builtin_packs.ssh_inventory import CATEGORIES, SshInventoryPack, digests
from pqlatte.engines.openssh import HostKey, ServerAlgorithms
from pqlatte.evidence import Evidence, Outcome
from pqlatte.limits import RateLimiter
from pqlatte.packs import RunContext, load_packs
from pqlatte.report import PackRun
from pqlatte.scope import Activity
from pqlatte.vuln import Vulnerability

ED25519 = HostKey("ssh-ed25519", None)
MODERN = ServerAlgorithms(
    software="OpenSSH_10.6",
    kex=("mlkem768x25519-sha256", "curve25519-sha256"),
    host_keys=("rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"),
    ciphers=("aes128-ctr",),
    macs=("hmac-sha2-256",),
)
LEGACY = ServerAlgorithms(
    software=None,
    kex=("diffie-hellman-group1-sha1",),
    host_keys=("ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com"),
    ciphers=("3des-cbc", "aes128-ctr"),
    macs=("hmac-md5",),
)


@dataclass
class Server:
    lists: ServerAlgorithms | None
    keys: dict[str, HostKey] = field(default_factory=dict)
    name: str = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None
    unknown: str = ""  # a host key algorithm the client does not have
    asked: list[tuple[str, ...]] = field(default_factory=list)

    def algorithms(self, host: str, port: int, timeout_s: float) -> ServerAlgorithms | None:
        return self.lists

    def can_ask_for(self, algorithms: tuple[str, ...]) -> bool:
        return algorithms != (self.unknown,)

    def host_key(
        self, host: str, port: int, algorithms: tuple[str, ...], timeout_s: float
    ) -> HostKey | None:
        self.asked.append(algorithms)
        return self.keys.get(algorithms[0])


def run(server: Server, *profiles: str) -> tuple[dict[str, Evidence], dict[str, Vulnerability]]:
    limiter = RateLimiter(60_000)
    ctx = RunContext(target="h", peer_profiles=profiles or tuple(CATEGORIES), limiter=limiter)
    results = list(SshInventoryPack(lambda: server).run(ctx))
    assert limiter.count == 1 + len(server.asked)
    checks = {str(r.data["profile"]): r for r in results if isinstance(r, Evidence)}
    return checks, {r.id: r for r in results if isinstance(r, Vulnerability)}


def test_modern_server_passes_with_one_connection_per_key() -> None:
    server = Server(MODERN, {"rsa-sha2-512": HostKey("ssh-rsa", 3072), "ssh-ed25519": ED25519})
    checks, vulns = run(server)
    assert vulns == {}
    assert {c.outcome for c in checks.values()} == {Outcome.PASSED}
    assert server.asked == [("rsa-sha2-512", "rsa-sha2-256"), ("ssh-ed25519",)]
    assert digests(tuple(checks.values()))["host-key"] == (
        "passed rsa-sha2-512 rsa-sha2-256 ssh-ed25519 [RSA-3072 ssh-ed25519] weak=0"
    )


def test_legacy_server_is_one_vulnerability_per_category() -> None:
    server = Server(LEGACY, {"ssh-rsa": HostKey("ssh-rsa", 1024)})
    checks, vulns = run(server)
    assert set(vulns) == {c.slug for c in CATEGORIES.values()}
    assert "weak RSA-1024 key" in checks["host-key"].summary
    assert "weak ssh-dss (1024-bit DSA)" in checks["host-key"].summary
    assert "key not received: ssh-dss" in checks["host-key"].summary
    assert server.asked == [("ssh-rsa",), ("ssh-dss",)]


def test_a_key_that_was_not_received_does_not_pass() -> None:
    checks, vulns = run(Server(MODERN, {"ssh-ed25519": ED25519}), "host-key")
    assert vulns == {}
    assert checks["host-key"].outcome is Outcome.OBSERVED
    assert "key not received: RSA" in checks["host-key"].summary


def test_a_key_the_client_cannot_ask_for_is_not_called_missing() -> None:
    server = Server(LEGACY, {"ssh-rsa": HostKey("ssh-rsa", 2048)}, unknown="ssh-dss")
    checks, _ = run(server, "host-key")
    ev = checks["host-key"]
    assert "key not checked, this ssh cannot ask for ssh-dss" in ev.summary
    assert "not received" not in ev.summary
    assert server.asked == [("ssh-rsa",)]
    assert ev.data["host_keys"] == [
        {"name": "RSA-2048", "type": "ssh-rsa", "bits": 2048, "held": True},
        {"name": "ssh-dss (not checked)", "held": False},
    ]


def test_an_unknown_name_does_not_pass() -> None:
    lists = ServerAlgorithms(None, (), (), ("x@vendor.example",), ())
    checks, vulns = run(Server(lists), "cipher", "mac")
    assert vulns == {}
    assert {c.outcome for c in checks.values()} == {Outcome.OBSERVED}
    assert "not known: x@vendor.example" in checks["cipher"].summary
    assert "nothing listed" in checks["mac"].summary


def test_no_ssh_server_is_unassessed() -> None:
    checks, _ = run(Server(None))
    assert set(digests(tuple(checks.values())).values()) == {"unchecked"}
    assert PackRun.from_results("p", "1", "h", checks.values()).unassessed


def test_unknown_profile_is_an_error() -> None:
    with pytest.raises(ValueError, match=r"unknown peer profiles: x \(use kex"):
        run(Server(MODERN), "x")


def test_pack_is_registered_as_discovery() -> None:
    cls = load_packs().packs["ssh-inventory"]
    assert cls is SshInventoryPack
    assert (cls.activity, cls.opt_in, cls.default_port) == (Activity.DISCOVERY, False, 22)
