import sys
from pathlib import Path

import pytest

from pqlatte.engines.harness import HarnessError, HarnessRefused
from pqlatte.engines.sig_harness import HarnessUnsupported, SigHarness, SigHello, accepts

REF = Path(__file__).parent / "fixtures" / "sig_harness_ref.py"


def ref(mode: str = "correct") -> SigHarness:
    return SigHarness([sys.executable, str(REF), mode])


def sh(script: str) -> SigHarness:
    return SigHarness(["/bin/sh", "-c", script])


def test_hello() -> None:
    with ref() as h:
        assert h.hello() == SigHello(frozenset({"ml-dsa"}), "pyca-correct")


@pytest.mark.parametrize(
    "line",
    ["pqlatte-kem-harness/1 scheme=ml-kem impl=x", "pqlatte-sig-harness/1 scheme=falcon", ""],
)
def test_other_programs_are_not_a_signature_harness(line: str) -> None:
    with sh(f"read x; echo '{line}'") as h, pytest.raises(HarnessError, match="not a pqlatte-sig"):
        h.hello()


def test_empty_values_are_sent_as_a_dash() -> None:
    with sh('read x; echo "ok $(echo "$x" | od -An -tx1 | tr -d " \\n")"') as h:
        assert h.sign("44", b"\1", b"", b"", b"\2") == b"sign 44 01 - - 02\n"


def test_unsupported_is_not_a_refusal() -> None:
    with ref() as h:
        with pytest.raises(HarnessUnsupported):
            h.sign("44", b"\1", b"m", b"", bytes(32))
        with pytest.raises(HarnessRefused, match="keygen: ValueError"):
            h.keygen("44", b"short")


def test_verify_answers() -> None:
    with sh("while read x; do echo ok 01; read x; echo ok 00; read x; echo ok 02; done") as h:
        assert h.verify("44", b"k", b"m", b"", b"s") is True
        assert h.verify("44", b"k", b"m", b"", b"s") is False
        with pytest.raises(HarnessError, match="expected 00 or 01, got '02'"):
            h.verify("44", b"k", b"m", b"", b"s")


def test_one_harness_may_have_several_schemes() -> None:
    with sh("read x; echo pqlatte-sig-harness/1 scheme=ml-dsa,slh-dsa impl=x") as h:
        assert h.hello().schemes == {"ml-dsa", "slh-dsa"}


def test_a_refused_request_is_not_accepted_and_unsupported_stays_unsupported() -> None:
    with sh("read x; echo err length; read x; echo err unsupported") as h:
        assert not accepts(h, "44", b"k", b"m", b"", b"s")
        with pytest.raises(HarnessUnsupported):
            accepts(h, "44", b"k", b"m", b"", b"s")
