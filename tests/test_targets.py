import pytest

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
