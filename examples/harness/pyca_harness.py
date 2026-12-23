"""Example harness: the ML-KEM and ML-DSA of the Python package ``cryptography``.

    pqlatte scan "harness:python examples/harness/pyca_harness.py kem" -p mlkem-wycheproof
    pqlatte scan "sig-harness:python examples/harness/pyca_harness.py sig" -p mldsa-wycheproof

A harness reads one request per line and prints one answer per line. The
protocol is in docs/architecture/writing-a-harness.md. Copy this file, keep
``main`` and ``unhex``, and replace the calls to the library.

What this library cannot do is answered with ``err unsupported``: it has no
ML-KEM-512, no SLH-DSA, and no way to fix the randomness of an encapsulation or
a signature. PQLatte then reports "not checked", never "passed".
"""

import sys
from typing import Any

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

IMPL = f"pyca-cryptography-{cryptography.__version__}"
HELLO = {
    "kem": f"pqlatte-kem-harness/1 scheme=ml-kem impl={IMPL}",
    "sig": f"pqlatte-sig-harness/1 scheme=ml-dsa impl={IMPL}",
}
KEM: dict[str, Any] = {"768": mlkem.MLKEM768PrivateKey, "1024": mlkem.MLKEM1024PrivateKey}
SIGN: dict[str, Any] = {
    "44": mldsa.MLDSA44PrivateKey,
    "65": mldsa.MLDSA65PrivateKey,
    "87": mldsa.MLDSA87PrivateKey,
}
VERIFY: dict[str, Any] = {
    "44": mldsa.MLDSA44PublicKey,
    "65": mldsa.MLDSA65PublicKey,
    "87": mldsa.MLDSA87PublicKey,
}


class Unsupported(Exception):
    """The library has no such function or parameter set."""


def unhex(word: str) -> bytes:
    return b"" if word == "-" else bytes.fromhex(word)


def kem(op: str, level: str, args: list[bytes]) -> list[bytes]:
    if level not in KEM or op not in {"keygen", "decaps"}:
        raise Unsupported
    # The private key travels as its seed: PQLatte hands back what keygen gave it.
    key = KEM[level].from_seed_bytes(args[0])
    if op == "keygen":
        return [key.public_key().public_bytes_raw(), args[0]]
    return [key.decapsulate(args[1])]


def sig(op: str, level: str, args: list[bytes]) -> list[bytes]:
    if level not in SIGN or op not in {"keygen", "verify"}:
        raise Unsupported
    if op == "keygen":
        return [SIGN[level].from_seed_bytes(args[0]).public_key().public_bytes_raw(), args[0]]
    public, message, context, signature = args
    try:
        VERIFY[level].from_public_bytes(public).verify(signature, message, context)
    except InvalidSignature:
        return [b"\0"]
    return [b"\1"]


def main() -> None:
    mode = sys.argv[1]
    run = {"kem": kem, "sig": sig}[mode]
    for line in sys.stdin:
        op, *words = line.split()
        if op == "hello":
            print(HELLO[mode], flush=True)
            continue
        try:
            answer = run(op, words[0], [unhex(w) for w in words[1:]])
            print("ok", *(b.hex() for b in answer), flush=True)
        except Unsupported:
            print("err unsupported", flush=True)
        except (ValueError, IndexError) as exc:  # the library refused the input
            print(f"err {type(exc).__name__}", flush=True)


if __name__ == "__main__":
    main()
