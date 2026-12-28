"""Implicit rejection observed over the wire, against a TLS client.

In TLS 1.3 the server encapsulates to the client's ML-KEM key, so it is the
client that decapsulates. Hand it a ciphertext of the right length whose
re-encryption cannot match and a correct client derives ``J(z || c')``
instead of the shared secret: its handshake keys differ from ours, so the
handshake must fail. A client that skips the re-encryption check derives the
honest key and finishes the handshake.

The wire shows only whether the handshake finished, so this sees exactly the
``accepted`` case of :mod:`pqlatte.rejection`: the check skipped *and* the
mutated ciphertext still decrypting to the same message. A client that
derives any other key aborts as well, so a wrong rejection formula is
invisible here and only a library harness finds it. wolfSSL 5.7.0 to 5.9.1
with AVX2 returns the original key, so it is visible; pqc_kyber 0.7.1 with
``avx2`` returns another key, so it is not.

Probes flip the lowest bit of one coefficient of ``c2``, the compressed
second part of the ciphertext. That moves the coefficient by ``q / 2**dv``,
well inside the ``q / 4`` the message decoder tolerates, so the decrypted
message does not change. Measured against a reference FIPS 203 decrypt on
2026-12-27: the message survived every one of 768 such probes for ML-KEM-768
and all 768 for ML-KEM-1024, over three key pairs each. ``c1`` is left alone:
a flip there changed the message too often to be a reliable probe.

Unlike recovering a key, detecting the broken check needs no static key and
no more than one handshake per probe, so the client's ephemeral key is not an
obstacle.
"""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from pqlatte import fo
from pqlatte.evidence import Evidence, EvidenceKind, Outcome

# Compression widths per level: (du, dv) of FIPS 203, Table 2. c1 is
# 32*du*k bytes and c2 is 32*dv bytes, with k the module rank.
_WIDTHS: dict[int, tuple[int, int]] = {512: (10, 4), 768: (10, 4), 1024: (11, 5)}

# Hybrid and pure groups that carry an ML-KEM ciphertext, and its level.
GROUPS: dict[str, int] = {
    "X25519MLKEM768": 768,
    "SecP256r1MLKEM768": 768,
    "SecP384r1MLKEM1024": 1024,
    "MLKEM512": 512,
    "MLKEM768": 768,
    "MLKEM1024": 1024,
}

# Hybrid SSH key exchanges of RFC 10042, which carry the ML-KEM ciphertext in
# the server's reply, and the level each one uses.
KEX: dict[str, int] = {
    "mlkem768x25519-sha256": 768,
    "mlkem768nistp256-sha256": 768,
    "mlkem1024nistp384-sha384": 1024,
}

# Coefficients per polynomial (FIPS 203: n = 256).
COEFFICIENTS = 256


def widths(level: int) -> tuple[int, int]:
    try:
        return _WIDTHS[level]
    except KeyError:
        raise ValueError(f"unknown level {level}; expected one of {sorted(_WIDTHS)}") from None


def c2_bytes(level: int) -> int:
    """Length of the compressed second part of the ciphertext."""
    return 32 * widths(level)[1]


def c2_start(level: int) -> int:
    """Offset of ``c2`` inside the ciphertext."""
    return fo.CIPHERTEXT_BYTES[level] - c2_bytes(level)


def coefficient_probe(level: int, index: int) -> tuple[int, int]:
    """Byte position and mask of the lowest bit of coefficient ``index`` of ``c2``."""
    if not 0 <= index < COEFFICIENTS:
        raise ValueError(f"coefficient {index} outside 0..{COEFFICIENTS - 1}")
    bit = index * widths(level)[1]
    return c2_start(level) + bit // 8, 1 << (bit % 8)


def probes(level: int, count: int) -> tuple[tuple[int, int], ...]:
    """``count`` probes spread over ``c2``, from its first coefficient to its last.

    Both ends matter: wolfSSL 5.7.0 to 5.9.1 with AVX2 leaves the last 32
    bytes of an ML-KEM-1024 ciphertext out of the comparison, so a probe
    that never reaches the tail would miss it.
    """
    if not 1 <= count <= COEFFICIENTS:
        raise ValueError(f"count must be 1..{COEFFICIENTS}, got {count}")
    last = COEFFICIENTS - 1
    if count == 1:
        return (coefficient_probe(level, last),)
    chosen = {round(i * last / (count - 1)) for i in range(count)}
    return tuple(coefficient_probe(level, i) for i in sorted(chosen))


class Reaction(StrEnum):
    """What the client did. finished: it derived the honest key. aborted: it gave up, as it
    has to if the ciphertext was changed. no_pq_share: it sent no ML-KEM key.
    """

    FINISHED = "finished"  # handshake completed: the honest key was derived
    ABORTED = "aborted"  # alert or close after our flight, as a correct client must
    NO_PQ_SHARE = "no_pq_share"  # the ClientHello carried no ML-KEM key share
    UNCLEAR = "unclear"  # timeout, or a failure before our flight


class Probe(BaseModel):
    """One handshake with one changed byte in the ML-KEM ciphertext."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    position: int = Field(ge=0, description="Byte of the ciphertext that was changed.")
    mask: int = Field(ge=1, le=0xFF, description="What the byte was XORed with.")
    reaction: Reaction


class ClientScan(BaseModel):
    """One client, one group: the control handshake and every probe."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    group: str = Field(description="A TLS group, or the name of an SSH key exchange.")
    level: int = Field(description="ML-KEM parameter set.")
    control: Reaction = Field(description="What the client did in an honest handshake.")
    results: tuple[Probe, ...] = Field(
        default=(), description="Empty if the control did not finish."
    )

    @property
    def usable(self) -> bool:
        """The client completes an honest handshake with us, so probes mean something."""
        return self.control is Reaction.FINISHED

    @property
    def accepted(self) -> tuple[int, ...]:
        """Positions the client took as valid: implicit rejection is broken."""
        return tuple(p.position for p in self.results if p.reaction is Reaction.FINISHED)

    @property
    def unclear(self) -> tuple[int, ...]:
        return tuple(
            p.position
            for p in self.results
            if p.reaction in (Reaction.UNCLEAR, Reaction.NO_PQ_SHARE)
        )

    @property
    def checked(self) -> int:
        return sum(1 for p in self.results if p.reaction in (Reaction.FINISHED, Reaction.ABORTED))

    @property
    def passed(self) -> bool:
        """Every probe got a clear answer, and it was the right one."""
        return self.usable and self.checked > 0 and not self.accepted and not self.unclear

    @property
    def outcome(self) -> Outcome:
        """One accepted ciphertext is enough to fail. An open question is not a pass."""
        if self.usable and self.accepted:
            return Outcome.FAILED
        return Outcome.PASSED if self.passed else Outcome.OBSERVED

    @property
    def name(self) -> str:
        return fo.display_name(fo.Scheme.MLKEM, self.level)


def level_of(mechanism: str) -> int:
    """The ML-KEM level of a TLS group or an SSH key exchange."""
    level = GROUPS.get(mechanism) or KEX.get(mechanism)
    if level is None:
        raise ValueError(f"group {mechanism} carries no ML-KEM ciphertext")
    return level


def _span(found: tuple[int, ...]) -> str:
    return f"{len(found)}" + (f"[{found[0]}..{found[-1]}]" if found else "")


def digest(scan: ClientScan) -> str:
    """One stable line per scan, for ground truth: state, counts and spans."""
    if not scan.usable:
        return f"inconclusive control={scan.control}"
    state = "unclear" if scan.outcome is Outcome.OBSERVED else scan.outcome.value
    line = f"{state} control={scan.control} checked={scan.checked} accepted={_span(scan.accepted)}"
    return line + (f" unclear={_span(scan.unclear)}" if scan.unclear else "")


def to_evidence(scan: ClientScan, engine: str, control: str) -> Evidence:
    """``control`` is what the protocol calls an honest exchange."""
    if not scan.usable:
        said = f"not checked, the control {control} did not finish ({scan.control})"
    elif scan.accepted:
        where = ", ".join(str(p) for p in scan.accepted)
        said = (
            f"the client accepted a changed ciphertext at byte {where}; implicit rejection broken"
        )
    elif scan.checked == 0:
        said = f"not checked, no clear answer to {len(scan.results)} changed ciphertexts"
    elif scan.unclear:
        said = (
            f"{scan.checked} of {len(scan.results)} changed ciphertexts rejected,"
            f" no clear answer to {len(scan.unclear)}"
        )
    else:
        said = f"{scan.checked} changed ciphertexts, all rejected"
    return Evidence(
        kind=EvidenceKind.REJECTION if scan.usable and scan.checked else EvidenceKind.ERROR,
        engine=engine,
        outcome=scan.outcome,
        summary=f"{scan.group}: {said}",
        data=scan.model_dump(mode="json"),
    )
