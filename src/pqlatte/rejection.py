"""Implicit-rejection scan of one KEM implementation through a harness.

Generate a key pair and a ciphertext, check the honest round trip, then
flip one bit at each ciphertext position and decapsulate. Every answer is
compared with the rejection key from ``pqlatte.fo``:

accepted  the original shared secret came back (rejection skipped and the
          decrypted message did not change, e.g. a compare that ignores
          the ciphertext tail)
wrong     any other value (rejection skipped with a changed message, a
          wrong rejection formula, or garbage)
refused   an error instead of a key. FIPS 203 has no such answer: the caller
          must not learn that the ciphertext was changed

Any of them fails the scan. Positions not listed were not checked.
"""

from collections.abc import Iterable
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import fo
from pqlatte.engines.harness import HarnessRefused
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme

# Fixed inputs make a scan reproducible: same implementation, same answers.
SEED = bytes(range(64))
M = bytes(range(0xA0, 0xC0))


class Kem(Protocol):
    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]: ...
    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]: ...
    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes: ...


class RejectionScan(BaseModel):
    """One bit changed at each position of a ciphertext, and what decapsulation gave."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scheme: Scheme
    level: int
    ciphertext_bytes: int = Field(gt=0)
    roundtrip: bool = Field(description="The honest ciphertext gave the honest key.")
    checked: int = Field(ge=0, description="Positions that were changed in turn.")
    accepted: tuple[int, ...] = Field(
        default=(), description="Positions whose change was not noticed: the honest key came back."
    )
    wrong: tuple[int, ...] = Field(
        default=(), description="Positions that gave a key other than the rejection key."
    )
    refused: tuple[int, ...] = Field(
        default=(), description="Positions that gave an error, which FIPS 203 does not allow."
    )

    @property
    def passed(self) -> bool:
        clean = not self.accepted and not self.wrong and not self.refused
        return self.roundtrip and self.checked > 0 and clean

    @property
    def only_refused(self) -> bool:
        """Every wrong answer was an error, so no key was given away."""
        return self.roundtrip and bool(self.refused) and not self.accepted and not self.wrong

    @property
    def name(self) -> str:
        return fo.display_name(self.scheme, self.level)


def scan(
    kem: Kem,
    scheme: Scheme,
    level: int,
    positions: Iterable[int] | None = None,
) -> RejectionScan:
    """Raises HarnessRefused if the harness cannot do an honest exchange."""
    ek, dk = kem.keygen(level, SEED)
    c, key = kem.encaps(level, ek, M)
    size = fo.CIPHERTEXT_BYTES[level]
    if len(c) != size or len(dk) != fo.dk_bytes(level):
        raise ValueError(
            f"{scheme} {level}: harness returned c={len(c)} dk={len(dk)} bytes,"
            f" expected c={size} dk={fo.dk_bytes(level)}"
        )
    roundtrip = kem.decaps(level, dk, c) == key
    accepted: list[int] = []
    wrong: list[int] = []
    refused: list[int] = []
    todo = range(size) if positions is None else sorted(set(positions))
    for pos in todo:
        bad = fo.flip(c, pos)
        try:
            got = kem.decaps(level, dk, bad)
        except HarnessRefused:
            refused.append(pos)
            continue
        if got == key:
            accepted.append(pos)
        elif got != fo.implicit_rejection_key(scheme, level, dk, bad):
            wrong.append(pos)
    return RejectionScan(
        scheme=scheme,
        level=level,
        ciphertext_bytes=size,
        roundtrip=roundtrip,
        checked=len(todo),
        accepted=tuple(accepted),
        wrong=tuple(wrong),
        refused=tuple(refused),
    )


def _positions(positions: tuple[int, ...]) -> str:
    return f"{len(positions)}" + (f"[{positions[0]}..{positions[-1]}]" if positions else "")


def digest(result: RejectionScan) -> str:
    """One stable line per scan, for ground truth: state, counts and spans."""
    state = "passed" if result.passed else "failed"
    return (
        f"{state} roundtrip={int(result.roundtrip)} checked={result.checked}"
        f" accepted={_positions(result.accepted)} wrong={_positions(result.wrong)}"
        + (f" refused={_positions(result.refused)}" if result.refused else "")
    )


def _span(positions: tuple[int, ...]) -> str:
    return f"{len(positions)} (bytes {positions[0]}..{positions[-1]})"


def to_evidence(result: RejectionScan, engine: str) -> Evidence:
    if result.passed:
        summary = f"{result.name}: {result.checked} mutated ciphertexts, all implicitly rejected"
    elif not result.roundtrip:
        summary = f"{result.name}: honest ciphertext did not round-trip"
    elif result.checked == 0:
        summary = f"{result.name}: no positions checked"
    else:
        parts = []
        if result.accepted:
            parts.append(f"original key returned for {_span(result.accepted)}")
        if result.wrong:
            parts.append(f"key other than the rejection key for {_span(result.wrong)}")
        if result.refused:
            parts.append(f"error instead of a key for {_span(result.refused)}")
        summary = f"{result.name}: " + "; ".join(parts) + "; implicit rejection broken"
    return Evidence(
        kind=EvidenceKind.REJECTION,
        engine=engine,
        summary=summary,
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )
