import sys
import time
from pathlib import Path

import pytest

from pqlatte import fo
from pqlatte.engines import EngineUnavailable
from pqlatte.engines.harness import MAX_LINE
from pqlatte.engines.kem_harness import HarnessError, HarnessRefused, KemHarness
from pqlatte.fo import Scheme

REF = Path(__file__).parent / "fixtures" / "kem_harness_ref.py"
SEED = bytes(range(64))
M = bytes(range(0xA0, 0xC0))


def ref(mode: str = "correct") -> KemHarness:
    return KemHarness([sys.executable, str(REF), mode], timeout_s=10)


def sh(script: str, timeout_s: float = 10) -> KemHarness:
    return KemHarness(["/bin/sh", "-c", script], timeout_s=timeout_s)


def test_hello() -> None:
    with ref() as h:
        hello = h.hello()
    assert (hello.scheme, hello.impl) == (Scheme.MLKEM, "kyber-py-correct")


@pytest.mark.parametrize("level", fo.levels())
def test_roundtrip_and_sizes(level: int) -> None:
    with ref() as h:
        ek, dk = h.keygen(level, SEED)
        c, k = h.encaps(level, ek, M)
        assert h.decaps(level, dk, c) == k
    assert (len(ek), len(dk), len(c)) == (
        fo.ek_bytes(level),
        fo.dk_bytes(level),
        fo.CIPHERTEXT_BYTES[level],
    )


def test_rejection_key_of_a_mutated_ciphertext() -> None:
    with ref() as h:
        ek, dk = h.keygen(768, SEED)
        c, _ = h.encaps(768, ek, M)
        bad = fo.flip(c, 0)
        assert h.decaps(768, dk, bad) == fo.implicit_rejection_key(Scheme.MLKEM, 768, dk, bad)


def test_err_answer_is_raised() -> None:
    with ref() as h, pytest.raises(HarnessRefused, match="keygen: KeyError"):
        h.keygen(256, SEED)


def test_malformed_answer_is_raised() -> None:
    with ref("garbage") as h:
        ek, dk = h.keygen(512, SEED)
        c, _ = h.encaps(512, ek, M)
        with pytest.raises(HarnessError, match="expected 1 hex fields"):
            h.decaps(512, dk, c)


def test_not_a_harness() -> None:
    with sh("read x; echo hi") as h, pytest.raises(HarnessError, match="not a pqlatte"):
        h.hello()


def test_unknown_scheme() -> None:
    with (
        sh("read x; echo 'pqlatte-kem-harness/1 scheme=frodo impl=x'") as h,
        pytest.raises(HarnessError, match="unknown scheme 'frodo'"),
    ):
        h.hello()


def test_unexpected_answer() -> None:
    with sh("read x; echo maybe") as h, pytest.raises(HarnessError, match="unexpected answer"):
        h.request("decaps")


def test_harness_exit_is_reported() -> None:
    with sh("exit 3") as h, pytest.raises(HarnessError, match="rc=3"):
        h.request("hello")


def test_exit_before_the_first_request_is_reported_the_same_way() -> None:
    with sh("exit 3") as h:
        h._proc.wait()
        with pytest.raises(HarnessError, match="rc=3"):
            h.request("hello")


def test_closed_input_of_a_live_harness() -> None:
    with sh("exec <&-; echo ready; sleep 5") as h:
        h._deadline = time.monotonic() + 5
        assert h.readline() == "ready"
        with pytest.raises(HarnessError, match="closed its input"):
            h.request("hello")


def test_silent_harness_times_out() -> None:
    with sh("sleep 30", timeout_s=0.2) as h, pytest.raises(HarnessError, match="no answer"):
        h.request("hello")


def test_harness_that_stops_reading_times_out() -> None:
    """The request is larger than a pipe holds, as an SLH-DSA signature is."""
    with (
        sh("exec sleep 30", timeout_s=0.3) as h,
        pytest.raises(HarnessError, match="request not read within"),
    ):
        h.request("verify", "00" * 100_000)


def test_time_limit_is_for_the_whole_answer() -> None:
    drip = "while :; do printf o; sleep 0.1; done"
    start = time.monotonic()
    with sh(drip, timeout_s=0.5) as h, pytest.raises(HarnessError, match="no answer within"):
        h.request("hello")
    assert time.monotonic() - start < 5


def test_overlong_line_is_refused() -> None:
    with (
        sh(f"read x; head -c {MAX_LINE + 1} /dev/zero | tr '\\0' a") as h,
        pytest.raises(HarnessError, match="longer than"),
    ):
        h.request("hello")


def test_missing_binary() -> None:
    with pytest.raises(EngineUnavailable, match="cannot start harness"):
        KemHarness(["/nonexistent/harness"])


def test_empty_command() -> None:
    with pytest.raises(ValueError, match="empty"):
        KemHarness([])


def test_environment_of_the_harness() -> None:
    script = 'read x; echo "ok $(printf %s "$WHO" | od -An -tx1 | tr -d " \\n")"; read x'
    with KemHarness(["/bin/sh", "-c", script], env={"PATH": "/usr/bin:/bin", "WHO": "me"}) as h:
        assert h.pid > 0
        assert h.request("x") == [b"me".hex()]
