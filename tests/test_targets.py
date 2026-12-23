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
    ],
)
def test_parse_target(target: str, parsed: tuple[str, int]) -> None:
    assert parse_target(target, 22) == parsed


@pytest.mark.parametrize("target", ["-oProxyCommand=x", "[-x]:22", "a b:22", "-h:22"])
def test_option_like_or_spaced_hosts_are_rejected(target: str) -> None:
    with pytest.raises(ValueError, match="bad target"):
        parse_target(target, 22)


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
