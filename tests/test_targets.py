import pytest

from pqlatte import targets
from pqlatte.targets import parse_target


@pytest.mark.parametrize(
    ("target", "parsed"),
    [
        ("example.com", ("example.com", 22)),
        ("example.com:2222", ("example.com", 2222)),
        ("[::1]:2222", ("::1", 2222)),
        ("[::1]", ("::1", 22)),
        ("2001:db8::1", ("2001:db8::1", 22)),
        ("smtp://mail.test", ("mail.test", 25)),
        ("smtp://mail.test:587", ("mail.test", 587)),
        ("postgres://[::1]", ("::1", 5432)),
    ],
)
def test_parse_target(target: str, parsed: tuple[str, int]) -> None:
    assert parse_target(target, 22) == parsed


@pytest.mark.parametrize("target", ["-oProxyCommand=x", "[-x]:22", "a b:22", "-h:22"])
def test_option_like_or_spaced_hosts_are_rejected(target: str) -> None:
    with pytest.raises(ValueError, match="bad target"):
        parse_target(target, 22)


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("https://h", r"unknown protocol .*known: ftp, imap, ldap, mysql, pop3, postgres, smtp"),
        ("SMTP://h", "unknown protocol"),
        ("://h", "unknown protocol"),
        ("smtp://", "bad target"),
        ("smtp://-x", "bad target"),
        ("smtp://h:0", "bad port"),
        ("smtp://imap://h", "only a host and a port"),
        ("postgres://user@h/db", "only a host and a port"),
        ("postgres://h/db", "only a host and a port"),
    ],
)
def test_bad_starttls_targets(target: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_target(target, 443)


def test_starttls_protocol() -> None:
    assert targets.starttls("imap://h:143") == "imap"
    assert targets.starttls("h:143") is None


def test_harness_targets() -> None:
    assert targets.is_harness("harness:./h")
    assert targets.is_harness("sig-harness:./h")
    assert not targets.is_harness("h:443")
    assert targets.harness_argv("sig-harness:./h --x=a:b") == ["./h", "--x=a:b"]
    assert targets.harness_argv("harness:docker run --rm -i 'img:1 x'") == [
        "docker",
        "run",
        "--rm",
        "-i",
        "img:1 x",
    ]


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("h:1", "not a harness target"),
        ("harness:  ", "empty harness"),
        ("harness:'x", "bad harness"),
    ],
)
def test_harness_argv_rejects(target: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        targets.harness_argv(target)
