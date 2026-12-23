"""A harness that computes nothing: fixed answers and fixed times, for benchmark tests.

    python bench_harness.py kem|sig [untimed|wrong|no-memory|garbage]

untimed    does not know ``bench``, like a harness written before it
wrong      decapsulates to another key, refuses its own signature
no-memory  cannot tell its peak memory
garbage    answers ``bench`` with too few numbers
"""

import sys

ANSWERS = {
    "kem": {"keygen": "aa01 bb", "encaps": "cc0102 dd", "decaps": "dd"},
    "sig": {"keygen": "aa01 bb", "sign": "ee010203", "verify": "01"},
}
HELLO = {
    "kem": "pqlatte-kem-harness/1 scheme=ml-kem impl=fake",
    "sig": "pqlatte-sig-harness/1 scheme=ml-dsa,slh-dsa impl=fake",
}


def answer(kind: str, mode: str, words: list[str]) -> str:
    if words == ["hello"]:
        return HELLO[kind]
    if words[0] == "bench":
        if mode == "untimed":
            return "err op"
        count = int(words[1])
        times = [100_000 + 1000 * (i % 3) for i in range(count - (mode == "garbage"))]
        peak = 0 if mode == "no-memory" else 2048
        return " ".join(map(str, ["ok", 90 * count, 100 * count, peak, *times]))
    if mode == "wrong" and words[0] in {"decaps", "verify"}:
        return "ok 00"
    return f"ok {ANSWERS[kind][words[0]]}"


def main() -> None:
    kind, mode = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
    for line in sys.stdin:
        print(answer(kind, mode, line.split()), flush=True)


if __name__ == "__main__":
    main()
