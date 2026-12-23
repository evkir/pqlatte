"""Reference signature harness for tests: ML-DSA from pyca/cryptography.

    python sig_harness_ref.py [correct|accept-all|no-verify|nothing]

It cannot sign deterministically, so ``sign`` is always ``err unsupported``.

accept-all  calls every signature valid, whatever its length
no-verify   does not support verification either, but generates keys
nothing     supports no request at all
"""

import sys
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

PRIVATE: dict[str, Any] = {
    "44": mldsa.MLDSA44PrivateKey,
    "65": mldsa.MLDSA65PrivateKey,
    "87": mldsa.MLDSA87PrivateKey,
}
PUBLIC: dict[str, Any] = {
    "44": mldsa.MLDSA44PublicKey,
    "65": mldsa.MLDSA65PublicKey,
    "87": mldsa.MLDSA87PublicKey,
}


def answer(mode: str, op: str, level: str, args: list[bytes]) -> str:
    if mode == "nothing" or op == "sign" or (op, mode) == ("verify", "no-verify"):
        return "err unsupported"
    if op == "keygen":
        key = PRIVATE[level].from_seed_bytes(args[0])
        return f"ok {key.public_key().public_bytes_raw().hex()} {args[0].hex()}"
    if mode == "accept-all":
        return "ok 01"
    pk, msg, ctx, sig = args
    try:
        PUBLIC[level].from_public_bytes(pk).verify(sig, msg, ctx)
    except InvalidSignature:
        return "ok 00"
    return "ok 01"


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "correct"
    for line in sys.stdin:
        op, *words = line.split()
        if op == "hello":
            print("pqlatte-sig-harness/1 scheme=ml-dsa impl=pyca-" + mode, flush=True)
            continue
        try:
            args = [bytes.fromhex(w.replace("-", "")) for w in words[1:]]
            out = answer(mode, op, words[0], args)
        except (KeyError, ValueError) as exc:
            out = f"err {type(exc).__name__}"
        print(out, flush=True)


if __name__ == "__main__":
    main()
