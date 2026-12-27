"""The probes of :mod:`pqlatte.client_fo` must keep the decrypted message.

Checked against kyber-py, an independent pure-Python FIPS 203 implementation,
through its inner K-PKE decrypt. If a probe changed the message, a client with
a broken re-encryption check would derive a key of its own instead of the
honest one and would abort like a correct client, so the wire probe would see
nothing.
"""

import pytest
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

from pqlatte import client_fo, fo
from pqlatte.fo import Scheme

SETS = {768: ML_KEM_768, 1024: ML_KEM_1024}
PROBES = 8


@pytest.mark.parametrize("level", sorted(SETS))
def test_geometry_matches_the_reference(level: int) -> None:
    kem = SETS[level]
    assert client_fo.widths(level) == (kem.du, kem.dv)
    assert client_fo.c2_start(level) == 32 * kem.du * kem.k
    assert client_fo.c2_bytes(level) == 32 * kem.dv


@pytest.mark.parametrize("level", sorted(SETS))
def test_a_c2_probe_keeps_the_message_and_is_still_rejected(level: int) -> None:
    kem = SETS[level]
    ek, dk = kem.keygen()
    key, ct = kem.encaps(ek)
    assert len(ct) == fo.CIPHERTEXT_BYTES[level]
    assert kem.decaps(dk, ct) == key
    dk_pke = dk[: 384 * kem.k]
    message = kem._k_pke_decrypt(dk_pke, ct)

    for pos, mask in client_fo.probes(level, PROBES):
        bad = fo.flip(ct, pos, mask)
        assert bad != ct
        assert len(bad) == len(ct)
        # The message survives, so a client that skips the check derives `key`.
        assert kem._k_pke_decrypt(dk_pke, bad) == message
        # A correct client derives the rejection key instead and cannot finish.
        rejected = kem.decaps(dk, bad)
        assert rejected != key
        assert rejected == fo.implicit_rejection_key(Scheme.MLKEM, level, dk, bad)
