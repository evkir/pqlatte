"""Wycheproof ML-KEM vectors (FIPS 203), run through a KEM harness.

The vectors ship gzipped in pqlatte/data/wycheproof (see SOURCE there for the
commit). Each test gives a 64-byte seed (d || z), the expected ek, a
ciphertext and the expected key:

valid    keygen(seed) must give ek, decaps(dk, c) must give K. This covers
         honest round trips, matrix-expansion edge cases and implicit
         rejection (random, bit-flipped and MalleableCiphertext ciphertexts).
invalid  a ciphertext of the wrong length, or a seed of the wrong length;
         the harness must refuse the request (``err``), not return a key.

``run_encaps`` uses a second file, for the other side of an exchange: valid keys
with the randomness to use, and encapsulation keys that FIPS 203, section 7.2
says to refuse (coefficients of q or more, a wrong length).

Only ML-KEM: the vectors do not apply to Kyber round 3.
"""

import gzip
import json
import lzma
from functools import cache
from importlib import resources
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import fo
from pqlatte.engines.kem_harness import HarnessRefused
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.rejection import SEED, Kem, M

# Groups whose failure means implicit rejection is broken, not just a wrong key.
REJECTION_FLAGS = frozenset({"MalleableCiphertext", "Strcmp"})


@cache
def vectors(level: int) -> list[dict[str, Any]]:
    """Every test for one level, with its group's source name added."""
    fo.ek_bytes(level)  # validates the level
    ref = resources.files("pqlatte") / "data" / "wycheproof" / f"mlkem_{level}_test.json.gz"
    doc = json.loads(gzip.decompress(ref.read_bytes()))
    return [{**t, "source": g["source"]["name"]} for g in doc["testGroups"] for t in g["tests"]]


@cache
def encaps_vectors(level: int) -> list[dict[str, Any]]:
    fo.ek_bytes(level)
    ref = resources.files("pqlatte") / "data" / "wycheproof" / f"mlkem_{level}_encaps_test.json.xz"
    doc = json.loads(lzma.decompress(ref.read_bytes()))
    return [t for g in doc["testGroups"] for t in g["tests"]]


class KatResult(BaseModel):
    """Wycheproof vectors of one ML-KEM parameter set."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    level: int
    total: int = Field(ge=0, description="Vectors run.")
    failed: tuple[int, ...] = Field(default=(), description="tcId of vectors with a wrong result.")
    rejection_failed: tuple[int, ...] = Field(
        default=(), description="Those of them that test implicit rejection."
    )
    operation: Literal["decapsulation", "encapsulation"] = "decapsulation"

    @property
    def passed(self) -> bool:
        return self.total > 0 and not self.failed

    @property
    def name(self) -> str:
        return fo.display_name(Scheme.MLKEM, self.level)


def _check(kem: Kem, level: int, t: dict[str, Any]) -> bool:
    seed, c = bytes.fromhex(t["seed"]), bytes.fromhex(t["c"])
    try:
        ek, dk = kem.keygen(level, seed)
        if t["result"] == "invalid" and not t.get("ek"):
            return False  # a malformed seed was accepted
        if t.get("ek") and ek.hex() != t["ek"]:
            return False
        k = kem.decaps(level, dk, c)
    except HarnessRefused:
        return bool(t["result"] == "invalid")
    return bool(t["result"] == "valid" and k.hex() == t["K"])


def run(kem: Kem, level: int) -> KatResult:
    """Raises HarnessRefused if the harness has no such parameter set."""
    # A valid seed: without this, a missing level looks like failed vectors.
    kem.keygen(level, SEED)
    tests = vectors(level)
    failed = [t for t in tests if not _check(kem, level, t)]
    return KatResult(
        level=level,
        total=len(tests),
        failed=tuple(t["tcId"] for t in failed),
        rejection_failed=tuple(
            t["tcId"] for t in failed if REJECTION_FLAGS & set(t.get("flags", ()))
        ),
    )


def _check_encaps(kem: Kem, level: int, t: dict[str, Any]) -> bool:
    try:
        c, k = kem.encaps(level, bytes.fromhex(t["ek"]), bytes.fromhex(t["m"]))
    except HarnessRefused:
        return bool(t["result"] == "invalid")
    return bool(t["result"] == "valid" and (c.hex(), k.hex()) == (t["c"], t["K"]))


def run_encaps(kem: Kem, level: int) -> KatResult:
    """What a TLS server does with a client's key. Raises HarnessRefused like ``run``."""
    ek, _ = kem.keygen(level, SEED)
    kem.encaps(level, ek, M)  # a valid key, for the same reason
    tests = encaps_vectors(level)
    failed = tuple(t["tcId"] for t in tests if not _check_encaps(kem, level, t))
    return KatResult(level=level, total=len(tests), failed=failed, operation="encapsulation")


def digest(result: KatResult) -> str:
    """One stable line per run, for ground truth."""
    state = "passed" if result.passed else "failed"
    failed = ",".join(str(i) for i in result.failed) or "-"
    return f"{state} total={result.total} failed={failed} rejection={len(result.rejection_failed)}"


def to_evidence(result: KatResult, engine: str) -> Evidence:
    vectors = "Wycheproof vectors"
    if result.operation == "encapsulation":
        vectors = "Wycheproof encapsulation vectors"
    if result.passed:
        summary = f"{result.name}: all {result.total} {vectors} passed"
    else:
        ids = ", ".join(str(i) for i in result.failed[:10])
        more = "" if len(result.failed) <= 10 else ", ..."
        summary = (
            f"{result.name}: {len(result.failed)} of {result.total} {vectors} failed"
            f" (tcId {ids}{more})"
        )
        if result.rejection_failed:
            summary += f"; {len(result.rejection_failed)} of them implicit-rejection vectors"
    return Evidence(
        kind=EvidenceKind.KAT,
        engine=engine,
        summary=summary,
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )
