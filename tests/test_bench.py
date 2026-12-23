import sys
from pathlib import Path

from pqlatte.engines.kem_harness import KemHarness

FAKE = Path(__file__).parent / "fixtures" / "bench_harness.py"


def test_harness_timing() -> None:
    with KemHarness([sys.executable, str(FAKE), "kem"]) as h:
        t = h.bench(3, "keygen", "768", "00")
    assert (t.cpu_us, t.wall_us, t.peak_kib) == (270, 300, 2048)
    assert t.ns == (100_000, 101_000, 102_000)
