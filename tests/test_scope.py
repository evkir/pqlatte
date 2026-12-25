from datetime import date
from pathlib import Path

import pytest

from pqlatte.scope import Activity, Scope, ScopeError, load_scope, resolve

D, A = Activity.DISCOVERY, Activity.ACTIVE


def never(host: str) -> list[str]:
    raise AssertionError(f"looked up {host}")


def scope(*targets: dict[str, object], **top: object) -> Scope:
    return Scope.model_validate({"version": 1, "name": "t", "target": list(targets), **top})


def refusal(s: Scope, host: str, port: int = 443, activity: Activity = D) -> str | None:
    return s.refusal(host, port, activity, resolver=never)


def test_only_the_listed_host_port_and_activity() -> None:
    s = scope({"host": "Example.com.", "ports": [443]})
    assert refusal(s, "example.com") is None
    assert refusal(s, "EXAMPLE.com.") is None
    assert refusal(s, "example.com", 8443) == "port 8443 is not listed for example.com"
    assert (
        refusal(s, "example.com", activity=A) == "active testing is not allowed for example.com:443"
    )


@pytest.mark.parametrize("host", ["www.example.com", "notexample.com", "example.com.evil.test"])
def test_subdomains_are_out_by_default(host: str) -> None:
    s = scope({"host": "example.com", "ports": "any"})
    assert refusal(s, host) == f"{host} is not listed"


def test_subdomains_when_asked_for() -> None:
    s = scope({"host": "example.com", "ports": "any", "subdomains": True})
    assert refusal(s, "a.b.example.com") is None
    assert refusal(s, "example.com") is None
    assert refusal(s, "notexample.com") == "notexample.com is not listed"
    assert "bad host name" in (refusal(s, "root@evil.example.com") or "")


def test_permissions_of_two_entries_do_not_add_up() -> None:
    s = scope(
        {"host": "10.0.0.0/24", "ports": [443]},
        {"host": "10.0.0.7", "ports": [8443], "allow": ["active"]},
    )
    assert refusal(s, "10.0.0.7", 8443, A) is None
    assert refusal(s, "10.0.0.7", 443, A) == "active testing is not allowed for 10.0.0.7:443"


@pytest.mark.parametrize(
    ("entry", "host", "ok"),
    [
        ("10.0.0.0/24", "10.0.0.255", True),
        ("10.0.0.0/24", "10.0.1.0", False),
        ("10.0.0.1", "::ffff:10.0.0.1", True),
        ("2001:db8::/32", "2001:DB8:0::1", True),
        ("2001:db8::1", "10.0.0.1", False),
        ("10.0.0.1", "example.com", False),
    ],
)
def test_addresses(entry: str, host: str, ok: bool) -> None:
    assert (refusal(scope({"host": entry, "ports": "any"}), host) is None) is ok


@pytest.mark.parametrize("host", ["127.1", "2130706433", "0x7f000001", "10.0.0.0x1"])
def test_address_look_alikes_are_refused(host: str) -> None:
    s = scope({"host": "127.0.0.0/8", "ports": "any"})
    assert "write addresses in full" in (refusal(s, host) or "")


def test_a_target_is_one_host_not_a_network() -> None:
    s = scope({"host": "10.0.0.0/24", "ports": "any"})
    assert refusal(s, "10.0.0.0/24") == "not a single host: '10.0.0.0/24'"


def test_resolve_returns_addresses() -> None:
    assert "127.0.0.1" in resolve("127.0.0.1")


def test_exclusions_win_and_cover_subdomains() -> None:
    s = scope(
        {"host": "example.com", "ports": "any", "subdomains": True},
        {"host": "10.0.0.0/24", "ports": "any"},
        exclude=["pay.example.com"],
    )
    assert refusal(s, "shop.example.com") is None
    assert refusal(s, "pay.example.com") == "pay.example.com is excluded"
    assert refusal(s, "a.pay.example.com") == "a.pay.example.com is excluded"
    s = scope({"host": "10.0.0.0/24", "ports": "any"}, exclude=["10.0.0.5"])
    assert refusal(s, "10.0.0.5") == "10.0.0.5 is excluded"
    assert refusal(s, "10.0.0.6") is None


def test_a_name_that_points_at_an_excluded_address() -> None:
    s = scope({"host": "example.com", "ports": [443]}, exclude=["10.0.0.0/30"])

    def ask(*ips: str) -> str | None:
        return s.refusal("example.com", 443, D, resolver=lambda _: list(ips))

    assert ask("192.0.2.1") is None
    assert ask("192.0.2.1", "10.0.0.2") == "example.com resolves to excluded address 10.0.0.2"

    def down(host: str) -> list[str]:
        raise OSError("no such host")

    assert "does not resolve" in (s.refusal("example.com", 443, D, resolver=down) or "")
    # Not authorized, so not even looked up.
    assert refusal(s, "other.com") == "other.com is not listed"


def test_an_address_of_an_excluded_name() -> None:
    s = scope(
        {"host": "10.0.0.0/24", "ports": "any"},
        {"host": "2001:db8::/64", "ports": "any"},
        exclude=["db.example.com"],
    )

    def ask(host: str) -> str | None:
        return s.refusal(host, 443, D, resolver=lambda _: ["10.0.0.5", "2001:db8::5"])

    assert ask("10.0.0.5") == "10.0.0.5 is an address of excluded db.example.com"
    assert ask("2001:db8:0::5") == "2001:db8:0::5 is an address of excluded db.example.com"
    assert ask("10.0.0.6") is None

    def down(host: str) -> list[str]:
        raise OSError("no such host")

    reason = s.refusal("10.0.0.6", 443, D, resolver=down) or ""
    assert "excluded db.example.com does not resolve" in reason
    # Not authorized, so nothing is looked up.
    assert refusal(s, "10.0.1.1") == "10.0.1.1 is not listed"


def test_expiry_is_the_last_valid_day() -> None:
    s = scope({"host": "h", "ports": "any"}, expires=date(2026, 12, 31))
    assert s.refusal("h", 1, D, today=date(2026, 12, 31)) is None
    assert s.refusal("h", 1, D, today=date(2027, 1, 1)) == "the scope expired on 2026-12-31"


GOOD = 'version = 1\nname = "x"\n[[target]]\nhost = "h"\nports = [443]\n'


def test_load(tmp_path: Path) -> None:
    f = tmp_path / "scope.toml"
    f.write_text("expires = 2026-12-31\n" + GOOD)
    loaded = load_scope(f)
    assert loaded.scope.expires == date(2026, 12, 31)
    assert loaded.scope.connections_per_minute == 60
    assert loaded.audit_path == tmp_path / "pqlatte-audit.jsonl"
    assert len(loaded.sha256) == 64


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("version = ", "bad scope file"),
        ("version = 1\nname = 'x'\n", "target: Field required"),
        (GOOD.replace("version = 1", "version = 2"), "version: "),
        (GOOD.replace('"h"', '"*.example.com"'), "wildcards are not supported"),
        (GOOD.replace('"h"', '"0.0.0.0/0"'), "whole Internet"),
        (GOOD.replace('"h"', '"10.0.0.1/24"'), "bad network"),
        (GOOD.replace('"h"', '"münchen.example"'), "punycode"),
        (GOOD.replace("ports = [443]", ""), "ports: Field required"),
        (GOOD.replace("[443]", "[0]"), "greater than or equal to 1"),
        (GOOD + "subdomains = true\n", "top-level name"),
        (GOOD.replace('"h"', '"10.0.0.1"') + "subdomains = true\n", "needs a host name"),
        (GOOD + "alow = []\n", "Extra inputs"),
        (GOOD + 'allow = ["everything"]\n', "'discovery' or 'active'"),
        ("connections_per_minute = 0\n" + GOOD, "connections_per_minute"),
    ],
)
def test_bad_files(tmp_path: Path, text: str, message: str) -> None:
    f = tmp_path / "scope.toml"
    f.write_text(text)
    with pytest.raises(ScopeError, match="bad scope file") as exc:
        load_scope(f)
    assert message in str(exc.value)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="cannot read scope file"):
        load_scope(tmp_path / "nope.toml")


def test_the_example_file_is_valid() -> None:
    s = load_scope(Path(__file__).parents[1] / "examples" / "scope.toml").scope
    assert refusal(s, "192.0.2.7", 8443, A) is None
    assert refusal(s, "192.0.2.5", 22) == "192.0.2.5 is excluded"
    assert s.refusal("www.example.com", 443, D, lambda _: ["198.51.100.1"]) is None
    assert s.refusal("www.example.com", 443, A, lambda _: ["198.51.100.1"]) is not None


def test_ports_for() -> None:
    entries = [
        {"host": "a.test", "ports": [443, 25], "subdomains": True},
        {"host": "mx.a.test", "ports": "any"},
        {"host": "b.test", "ports": [1], "allow": ["active"]},
    ]
    scope = Scope.model_validate(
        {"version": 1, "name": "t", "target": entries, "exclude": ["no.a.test"]}
    )
    assert scope.ports_for("www.a.test", (7,)) == (25, 443)
    assert scope.ports_for("mx.a.test", (7,)) == (7, 25, 443)
    for host in ("b.test", "no.a.test", "x.no.a.test", "c.test", "a.test/24", "*.a.test"):
        assert scope.ports_for(host, (7,)) == ()
