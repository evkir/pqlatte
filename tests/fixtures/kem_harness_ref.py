"""Reference KEM harness for tests: ML-KEM from kyber-py, optionally broken.

    python kem_harness_ref.py [correct|skip-rejection|tail-compare|explicit|garbage]

skip-rejection  never substitutes the rejection key (no-op cmov class,
                RUSTSEC-2026-0290 / 0288)
tail-compare    re-encryption compare ignores the last 32 bytes
                (wolfSSL CVE-2026-10097 class)
explicit        reports a changed ciphertext as an error
garbage         answers decaps with a malformed line
"""

import sys

from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

KEMS = {512: ML_KEM_512, 768: ML_KEM_768, 1024: ML_KEM_1024}


def decaps(mode: str, level: int, dk: bytes, c: bytes) -> bytes:
    kem = KEMS[level]
    k = kem.k
    dk_pke, ek_pke = dk[: 384 * k], dk[384 * k : 768 * k + 32]
    h, z = dk[768 * k + 32 : 768 * k + 64], dk[768 * k + 64 :]
    m = kem._k_pke_decrypt(dk_pke, c)
    key, r = kem._G(m + h)
    rejection: bytes = kem._J(z + c)
    c2 = kem._k_pke_encrypt(ek_pke, m, r)
    assert isinstance(key, bytes)
    if mode == "skip-rejection":
        return key
    if mode == "tail-compare":
        return key if c[:-32] == c2[:-32] else rejection
    if mode == "explicit" and c != c2:
        raise ValueError("ciphertext")
    return key if c == c2 else rejection


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "correct"
    for line in sys.stdin:
        w = line.split()
        if not w:
            continue
        try:
            if w[0] == "hello":
                out = "pqlatte-kem-harness/1 scheme=ml-kem impl=kyber-py-" + mode
            elif w[0] == "keygen":
                seed = bytes.fromhex(w[2])
                if len(seed) != 64:
                    raise ValueError("seed")
                ek, dk = KEMS[int(w[1])]._keygen_internal(seed[:32], seed[32:])
                out = f"ok {ek.hex()} {dk.hex()}"
            elif w[0] == "encaps":
                key, c = KEMS[int(w[1])]._encaps_internal(bytes.fromhex(w[2]), bytes.fromhex(w[3]))
                out = f"ok {c.hex()} {key.hex()}"
            elif w[0] == "decaps":
                if mode == "garbage":
                    out = "ok nothex"
                else:
                    level, dk, c = int(w[1]), bytes.fromhex(w[2]), bytes.fromhex(w[3])
                    if len(c) != 32 * (KEMS[level].du * KEMS[level].k + KEMS[level].dv):
                        raise ValueError("ciphertext length")
                    out = f"ok {decaps(mode, level, dk, c).hex()}"
            else:
                out = f"err unknown op {w[0]}"
        except (KeyError, ValueError, IndexError) as exc:
            out = f"err {type(exc).__name__}"
        print(out, flush=True)


if __name__ == "__main__":
    main()
