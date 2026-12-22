"""Implicit-rejection scan of one KEM implementation through a harness.

Generate a key pair and a ciphertext, check the honest round trip, then
flip one bit at each ciphertext position and decapsulate. Every answer is
compared with the rejection key from ``pqlatte.fo``:

accepted  the original shared secret came back (rejection skipped and the
          decrypted message did not change, e.g. a compare that ignores
          the ciphertext tail)
wrong     any other value (rejection skipped with a changed message, a
          wrong rejection formula, or garbage)

Either one fails the scan. Positions not listed were not checked.
"""

from collections.abc import Iterable
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import fo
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
    model_config = ConfigDict(frozen=True, extra="forbid")

    scheme: Scheme
    level: int
    ciphertext_bytes: int = Field(gt=0)
    roundtrip: bool
    checked: int = Field(ge=0)
    accepted: tuple[int, ...] = ()
    wrong: tuple[int, ...] = ()

    @property
    def passed(self) -> bool:
        return self.roundtrip and self.checked > 0 and not self.accepted and not self.wrong

    @property
    def name(self) -> str:
        return fo.display_name(self.scheme, self.level)


def scan(
    kem: Kem,
    scheme: Scheme,
    level: int,
    positions: Iterable[int] | None = None,
) -> RejectionScan:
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
    todo = range(size) if positions is None else sorted(set(positions))
    for pos in todo:
        bad = fo.flip(c, pos)
        got = kem.decaps(level, dk, bad)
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
    )


def _positions(positions: tuple[int, ...]) -> str:
    return f"{len(positions)}" + (f"[{positions[0]}..{positions[-1]}]" if positions else "")


def digest(result: RejectionScan) -> str:
    """One stable line per scan, for ground truth: state, counts and spans."""
    state = "passed" if result.passed else "failed"
    return (
        f"{state} roundtrip={int(result.roundtrip)} checked={result.checked}"
        f" accepted={_positions(result.accepted)} wrong={_positions(result.wrong)}"
    )


def level_digests(checks: Iterable[Evidence]) -> dict[str, str]:
    """Level -> digest for a pack run's checks; a level not checked is ``unchecked``."""
    out: dict[str, str] = {}
    for ev in checks:
        level = str(ev.data.get("level"))
        if ev.kind is EvidenceKind.REJECTION:
            out[level] = digest(RejectionScan.model_validate(ev.data))
        else:
            out[level] = "unchecked"
    return out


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
        summary = f"{result.name}: " + "; ".join(parts) + "; implicit rejection broken"
    return Evidence(
        kind=EvidenceKind.REJECTION,
        engine=engine,
        summary=summary,
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )
