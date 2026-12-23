import sys
from pathlib import Path

import pytest

from pqlatte import fo
from pqlatte.builtin_packs.kem_rejection import PROFILES, KemImplicitRejectionPack
from pqlatte.engines.kem_harness import HarnessError, KemHarness
from pqlatte.evidence import Evidence, Outcome
from pqlatte.packs import Result, RunContext, load_packs
from pqlatte.rejection import RejectionScan
from pqlatte.scan import run_pack
from pqlatte.vuln import Severity, Vulnerability

REF = Path(__file__).parent / "fixtures" / "kem_harness_ref.py"


class SampledHarness(KemHarness):
    """Reference harness that only answers a sample of mutations, to keep tests fast.

    Positions outside the sample get the correct rejection key without a round
    trip to the subprocess, so the pack still sees every position.
    """

    SAMPLE = 41

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        if not hasattr(self, "_honest"):
            self._honest: dict[int, bytes] = {}
        if level not in self._honest:
            self._honest[level] = c
            return super().decaps(level, dk, c)
        honest = self._honest[level]
        diff = [i for i, (a, b) in enumerate(zip(honest, c, strict=True)) if a != b]
        if diff and diff[0] % self.SAMPLE and diff[0] < len(c) - 32:
            return fo.implicit_rejection_key(fo.Scheme.MLKEM, level, dk, c)
        return super().decaps(level, dk, c)


def factory(mode: str) -> type[KemHarness]:
    class Mode(SampledHarness):
        def __init__(self, argv: list[str], timeout_s: float = 10.0) -> None:
            super().__init__([sys.executable, str(REF), mode], timeout_s)

    return Mode


def run(mode: str, *peers: str) -> list[Result]:
    pack = KemImplicitRejectionPack(factory(mode))
    ctx = RunContext(target="harness:ref", peer_profiles=peers or tuple(PROFILES))
    return list(pack.run(ctx))


def test_correct_mlkem_passes_every_level() -> None:
    results = run("correct")
    assert len(results) == 3
    assert all(isinstance(r, Evidence) and r.outcome is Outcome.PASSED for r in results)
    assert [r.data["level"] for r in results if isinstance(r, Evidence)] == [512, 768, 1024]


def test_skipped_rejection_is_one_vulnerability() -> None:
    results = run("skip-rejection", "512", "1024")
    (vuln,) = [r for r in results if isinstance(r, Vulnerability)]
    assert vuln.title == "ML-KEM implicit rejection bypass (ML-KEM-512, ML-KEM-1024)"
    assert vuln.target == "harness:ref"
    assert len(vuln.evidence) == 2


def test_tail_bug_is_found_in_the_tail_only() -> None:
    results = run("tail-compare", "768")
    ev = results[0]
    assert isinstance(ev, Evidence)
    assert ev.outcome is Outcome.FAILED
    scan = RejectionScan.model_validate(ev.data)
    bad = scan.accepted + scan.wrong
    assert bad
    assert all(1056 <= p < 1088 for p in bad)


def test_an_error_instead_of_the_rejection_key_is_a_weakness_of_its_own() -> None:
    results = run("explicit", "768")
    ev, vuln = results
    assert isinstance(ev, Evidence)
    assert (ev.outcome, ev.data["accepted"], ev.data["wrong"]) == (Outcome.FAILED, [], [])
    assert "ML-KEM-768: error instead of a key for " in ev.summary
    assert isinstance(vuln, Vulnerability)
    assert (vuln.id, vuln.severity) == ("mlkem-explicit-rejection", Severity.LOW)


class Refuses512(KemHarness):
    def __init__(self, argv: list[str], timeout_s: float = 10.0) -> None:
        script = (
            "import runpy, sys\n"
            "sys.argv = ['h', 'correct']\n"
            "real = sys.stdin\n"
            "class In:\n"
            "    def __iter__(self):\n"
            "        for line in real:\n"
            "            if line.startswith('keygen 512'):\n"
            "                print('err level not built', flush=True); continue\n"
            "            yield line\n"
            "sys.stdin = In()\n"
            f"runpy.run_path({str(REF)!r}, run_name='__main__')\n"
        )
        super().__init__([sys.executable, "-c", script], timeout_s)


def test_refused_level_is_not_checked_rather_than_failed() -> None:
    pack = KemImplicitRejectionPack(Refuses512)
    results = list(pack.run(RunContext(target="harness:r", peer_profiles=("512",))))
    (ev,) = results
    assert isinstance(ev, Evidence)
    assert ev.outcome is Outcome.OBSERVED
    assert ev.summary == "ML-KEM-512: not checked, harness refused: keygen: level not built"


def test_dead_harness_fails_the_run() -> None:
    def dead(argv: list[str], timeout_s: float) -> KemHarness:
        return KemHarness(["/bin/sh", "-c", "exit 7"], timeout_s)

    class Pack(KemImplicitRejectionPack):
        def __init__(self) -> None:
            super().__init__(dead)

    run_ = run_pack(Pack, "harness:x", None, 5)
    assert run_.error is not None
    assert "HarnessError" in run_.error
    with pytest.raises(HarnessError):
        list(Pack().run(RunContext(target="harness:x", peer_profiles=("768",))))


def test_unknown_profile() -> None:
    with pytest.raises(ValueError, match="unknown peer profiles: 2048"):
        run("correct", "2048")


def test_network_target_is_refused() -> None:
    assert not KemImplicitRejectionPack.accepts("example.com:443")
    assert KemImplicitRejectionPack.accepts("harness:./h")


def test_pack_is_registered() -> None:
    assert load_packs().packs["mlkem-implicit-rejection"] is KemImplicitRejectionPack
