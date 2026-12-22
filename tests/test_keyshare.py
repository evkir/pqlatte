from pathlib import Path

import pytest

from pqlatte import keyshare
from pqlatte.keyshare import KeyShareScan, Part, Reaction, digest, parse_output, react

# Output of tlsfuzzer 51aad6e against real servers, tracebacks removed.
FIXTURES = Path(__file__).parent / "fixtures" / "tlsfuzzer"
X, P256, P384 = keyshare.GROUPS


def scan(fixture: str, group: str) -> KeyShareScan:
    results = parse_output((FIXTURES / f"{fixture}.txt").read_text())
    return KeyShareScan.build(group, results, alive_after=True)


@pytest.mark.parametrize(
    ("fixture", "group", "want"),
    [
        ("wolfssl-5.8.4", X, "other_alert=3 accepted=4 missing=pq"),
        ("wolfssl-5.8.4", P256, "other_alert=5 accepted=5 missing=pq,classical"),
        ("wolfssl-5.8.4", P384, "other_alert=5 accepted=5 missing=pq,classical"),
        ("wolfssl-5.9.2", X, "rejected=1 other_alert=6 missing=none"),
        ("wolfssl-5.9.2", P256, "rejected=2 other_alert=8 missing=none"),
        ("wolfssl-5.9.6", X, "rejected=7 missing=none"),
        ("wolfssl-5.9.6", P384, "rejected=10 missing=none"),
        ("openssl-3.5.10", X, "rejected=7 missing=none"),
        ("openssl-3.5.10", P256, "rejected=9 accepted=1 missing=none"),
    ],
)
def test_real_output(fixture: str, group: str, want: str) -> None:
    assert digest(scan(fixture, group)) == want


def test_every_probe_we_name_exists_upstream() -> None:
    ran = parse_output((FIXTURES / "wolfssl-5.9.6.txt").read_text())
    for group in keyshare.GROUPS:
        assert keyshare.probe_names(group).keys() <= ran.keys()
        assert ran[keyshare.control_name(group)] is None


def test_a_valid_point_in_a_forbidden_format_is_a_remark_not_a_missing_check() -> None:
    s = scan("openssl-3.5.10", P256)
    assert s.accepted(Part.POINT_FORMAT) == ["invalid ECDH point format: hybrid"]
    assert s.missing_checks == []
    assert s.conclusive
    assert s.remarks() == ["accepts forbidden point format (hybrid)"]


def test_remarks_name_the_alert_that_came_instead() -> None:
    assert scan("wolfssl-5.9.2", X).remarks() == [
        "6 refused with close_notify instead of illegal_parameter"
    ]


UNEXPECTED = "AssertionError: Unexpected message from peer: "


@pytest.mark.parametrize(
    ("error", "want"),
    [
        (None, (Reaction.REJECTED, None)),
        (UNEXPECTED + "Handshake(server_hello)", (Reaction.ACCEPTED, None)),
        # A HelloRetryRequest is a ServerHello on the wire, but it uses no key.
        (UNEXPECTED + "Handshake(server_hello, hello_retry_request)", (Reaction.RETRIED, None)),
        ("AssertionError: Unexpected closure from peer", (Reaction.CLOSED, None)),
        (
            "AssertionError: Alert level 1 != 2",
            (Reaction.OTHER_ALERT, "illegal_parameter as a warning"),
        ),
    ],
)
def test_react(error: str | None, want: tuple[Reaction, str | None]) -> None:
    assert react(error) == want


@pytest.mark.parametrize(
    "error",
    [
        "AssertionError: Timeout when waiting for peer message",
        "ConnectionRefusedError: [Errno 111] Connection refused",
        UNEXPECTED + "ApplicationData(len=5)",
        "no result",
    ],
)
def test_anything_else_is_unclear(error: str) -> None:
    assert react(error) == (Reaction.UNCLEAR, error)


def test_parser_keeps_each_result_with_its_own_probe() -> None:
    out = (
        "a: one ...\nTraceback (most recent call last):\n"
        "socket.gaierror: [Errno -2] Name or service not known\n\n"
        "sanity ...\nOK\n\nb: two ...\nOK\n\nc: three ...\n"
    )
    assert parse_output(out) == {
        "a: one": "socket.gaierror: [Errno -2] Name or service not known",
        "sanity": None,
        "b: two": None,
        "c: three": "no result",
    }


def test_missing_probe_is_unclear_and_blocks_a_conclusion() -> None:
    names = dict.fromkeys(keyshare.probe_names(X))
    names.pop("x25519mlkem768: padded key share")
    s = KeyShareScan.build(X, names, alive_after=True)
    assert s.reactions["padded key share"] is Reaction.UNCLEAR
    assert not s.conclusive


def test_data_round_trip_and_dead_server() -> None:
    s = KeyShareScan.build(X, dict.fromkeys(keyshare.probe_names(X)), alive_after=False)
    assert not s.conclusive
    assert KeyShareScan.from_data(s.data()) == s
    assert digest(s) == "rejected=7 missing=none dead_after"
