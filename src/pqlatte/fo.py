"""Fujisaki-Okamoto implicit rejection: the value a correct decapsulation returns.

A KEM built with the FO transform re-encrypts the decrypted message and, if
the result differs from the received ciphertext, must return a pseudorandom
key derived from the secret ``z`` instead of the real one. That value is
fully determined by the decapsulation key and the ciphertext, so a checker
holding ``dk`` can compute it and demand it exactly:

ML-KEM (FIPS 203, Algorithm 18)   K = J(z || c)  = SHAKE256(z || c, 32)
Kyber round 3 (spec v3.02)        K = KDF(z || H(c)) = SHAKE256(z || SHA3-256(c), 32)

Comparing against the original shared secret only catches implementations
that skip rejection *and* decrypt the mutated ciphertext to the same
message. Comparing against the rejection value also catches a rejection
step that is skipped outright (e.g. a no-op constant-time move).

Both schemes store ``z`` as the last 32 bytes of the decapsulation key.
"""

import hashlib
from enum import StrEnum

# Module rank k per security level; key and ciphertext sizes follow from it
# and are the same for ML-KEM and Kyber round 3.
_RANK = {512: 2, 768: 3, 1024: 4}
CIPHERTEXT_BYTES = {512: 768, 768: 1088, 1024: 1568}
Z_BYTES = 32
KEY_BYTES = 32


class Scheme(StrEnum):
    MLKEM = "ml-kem"  # FIPS 203
    KYBER_R3 = "kyber-r3"  # CRYSTALS-Kyber round 3, pre-FIPS


def display_name(scheme: Scheme, level: int) -> str:
    return f"{'ML-KEM' if scheme is Scheme.MLKEM else 'Kyber'}-{level}"


def levels() -> tuple[int, ...]:
    return tuple(_RANK)


def _rank(level: int) -> int:
    try:
        return _RANK[level]
    except KeyError:
        raise ValueError(f"unknown level {level}; expected one of {levels()}") from None


def ek_bytes(level: int) -> int:
    return 384 * _rank(level) + 32


def dk_bytes(level: int) -> int:
    # dk_PKE || ek || H(ek) || z
    return 768 * _rank(level) + 96


def implicit_rejection_key(scheme: Scheme, level: int, dk: bytes, c: bytes) -> bytes:
    """Key a correct implementation returns for a ciphertext that fails re-encryption."""
    if len(dk) != dk_bytes(level):
        raise ValueError(f"level {level} dk must be {dk_bytes(level)} bytes, got {len(dk)}")
    if len(c) != CIPHERTEXT_BYTES[level]:
        raise ValueError(
            f"level {level} ciphertext must be {CIPHERTEXT_BYTES[level]} bytes, got {len(c)}"
        )
    z = dk[-Z_BYTES:]
    if scheme is Scheme.MLKEM:
        return hashlib.shake_256(z + c).digest(KEY_BYTES)
    return hashlib.shake_256(z + hashlib.sha3_256(c).digest()).digest(KEY_BYTES)


def flip(c: bytes, pos: int, mask: int = 0x01) -> bytes:
    """``c`` with ``mask`` XORed into byte ``pos``."""
    if not 0 <= pos < len(c):
        raise ValueError(f"position {pos} outside a {len(c)}-byte ciphertext")
    if not 1 <= mask <= 0xFF:
        raise ValueError("mask must be a non-zero byte")
    out = bytearray(c)
    out[pos] ^= mask
    return bytes(out)
