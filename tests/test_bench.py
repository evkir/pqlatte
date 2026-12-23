import json
import shlex
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte import bench
from pqlatte.cli import EXIT_UNASSESSED, app
from pqlatte.engines.harness import HarnessError
from pqlatte.engines.kem_harness import KemHarness

FAKE = Path(__file__).parent / "fixtures" / "bench_harness.py"


def target(kind: str, mode: str = "") -> str:
    prefix = "harness" if kind == "kem" else "sig-harness"
    return f"{prefix}:{shlex.join([sys.executable, str(FAKE), kind, *([mode] if mode else [])])}"


def one(kind: str, name: str, mode: str = "") -> bench.SetResult:
    (result,) = bench.run([target(kind, mode)], [name], seconds=0).results
    return result


def test_harness_timing() -> None:
    with KemHarness([sys.executable, str(FAKE), "kem"]) as h:
        t = h.bench(3, "keygen", "768", "00")
    assert (t.cpu_us, t.wall_us, t.peak_kib) == (270, 300, 2048)
    assert t.ns == (100_000, 101_000, 102_000)


def test_kem() -> None:
    r = one("kem", "768")
    assert (r.impl, r.name, r.note) == ("fake", "ML-KEM-768", None)
    assert [op.name for op in r.operations] == ["keygen", "encaps", "decaps"]
    assert r.sizes == {"public key": 2, "ciphertext": 3}
    assert r.peak_kib == 2048
    op = r.operations[0]
    assert (op.batches, op.batch_size) == (6, 10)  # 1 ms of 100 us each
    assert op.cpu_percent == pytest.approx(90)
    assert op.stats.median == 101_000
    assert op.stats.mean == pytest.approx(100_900)
    assert (op.stats.low, op.stats.high, op.stats.minimum) == (101_000, 101_000, 100_000)


@pytest.mark.parametrize(
    ("name", "full"), [("65", "ML-DSA-65"), ("SHAKE-192f", "SLH-DSA-SHAKE-192f")]
)
def test_signatures(name: str, full: str) -> None:
    r = one("sig", name)
    assert (r.name, r.note) == (full, None)
    assert [op.name for op in r.operations] == ["keygen", "sign", "verify"]
    assert r.sizes == {"public key": 2, "signature": 4}


@pytest.mark.parametrize(
    ("kind", "name", "mode", "note", "operations"),
    [
        ("kem", "512", "untimed", "harness refused: bench: op", 0),
        ("kem", "512", "garbage", "bench: expected 4 numbers, got 3 fields", 0),
        ("kem", "512", "wrong", "decapsulation gives another key", 2),
        ("sig", "44", "wrong", "own signature refused", 2),
    ],
)
def test_what_could_not_be_measured(
    kind: str, name: str, mode: str, note: str, operations: int
) -> None:
    r = one(kind, name, mode)
    assert r.note is not None
    assert r.note.startswith(note)
    assert len(r.operations) == operations


def test_unknown_memory_is_not_zero() -> None:
    assert one("kem", "512", "no-memory").peak_kib is None


def test_libraries_are_measured_side_by_side() -> None:
    result = bench.run([target("kem"), target("kem", "no-memory")], ["512", "768"], seconds=0)
    names = [(r.name, r.target == target("kem")) for r in result.results]
    assert names == [
        ("ML-KEM-512", True),
        ("ML-KEM-512", False),
        ("ML-KEM-768", True),
        ("ML-KEM-768", False),
    ]
    text = bench.to_text(result)
    assert f"fake [1]: {target('kem')}\n" in text  # both say they are "fake"
    assert "ML-KEM-512  fake [2]  keygen     101.0 us" in text


def test_time_is_a_limit_not_a_count() -> None:
    (r,) = bench.run([target("kem")], ["512"], seconds=0.1).results
    assert r.operations[0].batches > bench.MIN_BATCHES


@pytest.mark.parametrize(
    ("n", "low", "high"),
    # Ranks (from 1) from the binomial distribution, as in tables of the sign test.
    [(5, None, None), (6, 1, 6), (8, 1, 8), (9, 2, 8), (20, 6, 15), (100, 40, 61)],
)
def test_confidence_interval(n: int, low: int | None, high: int | None) -> None:
    s = bench.summarize([[i] for i in range(n, 0, -1)])
    assert (s.low, s.high) == (low, high)
    assert s.median == (n + 1) / 2


def test_a_batch_counts_once() -> None:
    s = bench.summarize([[1, 1, 1000], [2, 2, 2], [3, 3, 3]])
    assert (s.median, s.p95, s.minimum) == (2, 3, 1)
    assert s.mean == pytest.approx(1017 / 9)


def test_cpu_model(tmp_path: Path) -> None:
    info = tmp_path / "cpuinfo"
    info.write_text("processor\t: 0\nmodel name\t: Test CPU @ 1 GHz\n", encoding="utf-8")
    assert bench.cpu_model(info) == "Test CPU @ 1 GHz"
    assert bench.cpu_model(tmp_path / "missing")


runner = CliRunner()


def test_cli_text() -> None:
    result = runner.invoke(app, ["bench", target("sig"), "--set", "44", "--seconds", "0"])
    assert result.exit_code == 0
    assert "ML-DSA-44  fake     verify" in result.stdout
    assert "public key 2 B, signature 4 B, harness process peak 2.0 MiB" in result.stdout


def test_cli_json_file(tmp_path: Path) -> None:
    out = tmp_path / "b.json"
    args = ["--set", "512", "--seconds", "0", "-f", "json", "-o", str(out)]
    result = runner.invoke(app, ["bench", target("kem", "untimed"), *args])
    assert result.exit_code == EXIT_UNASSESSED
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["results"][0]["note"] == "harness refused: bench: op"
    assert bench.Benchmark.model_validate(doc).seconds == 0


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["example.com"], "not a harness target"),
        (["harness:/nonexistent"], "cannot start harness"),
        ([target("kem"), "--set", "44"], "no target has"),
    ],
)
def test_cli_errors(args: list[str], message: str) -> None:
    result = runner.invoke(app, ["bench", *args])
    assert result.exit_code == 2
    assert message in result.output


def test_a_harness_that_is_not_one() -> None:
    with pytest.raises(HarnessError):
        bench.run(["harness:true"], seconds=0)
