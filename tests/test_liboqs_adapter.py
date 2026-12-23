"""The adapter against a stand-in for liboqs; the lab runs it against the real one."""

import ctypes
import io
from collections.abc import Callable
from typing import Any, cast

import pytest

from pqlatte.adapters import liboqs
from pqlatte.adapters._serve import KEM_SIZES, SIG_SIZES, answer
from pqlatte.adapters.liboqs import Liboqs

SEED = bytes(range(32))


def _fill(buffer: Any, data: bytes) -> None:
    ctypes.memmove(buffer, data, len(data))


class FakeLib:
    """The C functions the adapter calls, echoing what they were given."""

    def __init__(self, draw: int = 32, status: int = 0) -> None:
        self.seen: list[tuple[Any, ...]] = []
        self.names: list[bytes] = []
        random: list[Callable[[int, int], None]] = []

        def drawn() -> bytes:
            buf = ctypes.create_string_buffer(draw)
            random[-1](ctypes.addressof(buf), draw)
            return buf.raw

        def new(name: bytes) -> int | None:
            self.names.append(name)
            return None if name.endswith((b"87", b"1024")) else 7

        def set_random(callback: Callable[[int, int], None]) -> None:
            random.append(callback)

        def two(_: int, a: Any, b: Any, *rest: bytes) -> int:
            _fill(a, b"A")
            _fill(b, rest[-1][:32])
            return status

        def decaps(_: int, k: Any, c: bytes, dk: bytes) -> int:
            self.seen.append((c, dk))
            _fill(k, b"K" * 32)
            return status

        def keypair(_: int, pk: Any, sk: Any) -> int:
            _fill(pk, b"P")
            _fill(sk, drawn())
            return status

        def sign(_: int, sig: Any, n: Any, *rest: Any) -> int:
            self.seen.append(rest)
            _fill(sig, drawn())
            n._obj.value = 32
            return status

        def verify(_: int, *rest: Any) -> int:
            self.seen.append(rest)
            return 0 if rest[2] == b"good" else -1

        self.OQS_init = lambda: None
        self.OQS_version = lambda: b"9.9"
        self.OQS_randombytes_custom_algorithm = set_random
        self.OQS_KEM_new = new
        self.OQS_SIG_new = new
        self.OQS_KEM_keypair_derand = two
        self.OQS_KEM_encaps_derand = two
        self.OQS_KEM_decaps = decaps
        self.OQS_SIG_keypair = keypair
        self.OQS_SIG_sign_with_ctx_str = sign
        self.OQS_SIG_verify_with_ctx_str = verify


def adapter(lib: FakeLib) -> Liboqs:
    return Liboqs(cast(ctypes.CDLL, lib))


def ask(lib: FakeLib, mode: str, *words: object) -> str:
    text = " ".join((w.hex() or "-") if isinstance(w, bytes) else str(w) for w in words)
    return answer(adapter(lib), mode, text)


def test_hello() -> None:
    assert ask(FakeLib(), "kem", "hello") == "pqlatte-kem-harness/1 scheme=ml-kem impl=liboqs-9.9"
    assert ask(FakeLib(), "sig", "hello") == (
        "pqlatte-sig-harness/1 scheme=ml-dsa,slh-dsa impl=liboqs-9.9"
    )


def test_kem_requests() -> None:
    lib, (ek, dk, c) = FakeLib(), KEM_SIZES["768"]
    ok, got_ek, got_dk = ask(lib, "kem", "keygen", 768, SEED * 2).split()
    assert (ok, len(got_ek), len(got_dk)) == ("ok", 2 * ek, 2 * dk)
    assert got_dk.startswith(SEED.hex())
    assert lib.names == [b"ML-KEM-768"]
    ok, got_c, got_k = ask(lib, "kem", "encaps", 768, bytes(ek), SEED).split()
    assert (len(got_c), got_k) == (2 * c, SEED.hex())
    assert ask(lib, "kem", "decaps", 768, bytes(dk), bytes(c)) == f"ok {(b'K' * 32).hex()}"


def test_signature_requests() -> None:
    lib, (pk, sk, _) = FakeLib(), SIG_SIZES["44"]
    ok, got_pk, got_sk = ask(lib, "sig", "keygen", 44, SEED).split()
    assert (ok, len(got_pk), len(got_sk)) == ("ok", 2 * pk, 2 * sk)
    assert got_sk.startswith(SEED.hex())
    assert ask(lib, "sig", "sign", 44, bytes(sk), b"msg", b"", SEED) == f"ok {SEED.hex()}"
    assert lib.seen[-1][:4] == (b"msg", 3, b"", 0)
    assert ask(lib, "sig", "verify", 44, bytes(pk), b"m", b"ctx", b"good") == "ok 01"
    assert lib.seen[-1] == (b"m", 1, b"good", 4, b"ctx", 3, bytes(pk))
    assert ask(lib, "sig", "verify", 44, bytes(pk), b"m", b"", b"") == "ok 00"


def test_slh_dsa_requests() -> None:
    """Keys come from 3n bytes; deterministic signing uses PK.seed as randomness."""
    lib, (_, sk, _) = FakeLib(draw=72), SIG_SIZES["SHAKE-192f"]
    seed = bytes(range(72))
    ok, _, got_sk = ask(lib, "sig", "keygen", "SHAKE-192f", seed).split()
    assert (ok, len(got_sk)) == ("ok", 2 * sk)
    assert got_sk.startswith(seed.hex())
    assert lib.names == [b"SLH_DSA_PURE_SHAKE_192F"]
    key = bytes(range(sk))
    lib = FakeLib(draw=24)
    signed = ask(lib, "sig", "sign", "SHAKE-192f", key, b"m", b"", b"").removeprefix("ok ")
    assert signed.startswith(key[48:72].hex())
    signed = ask(lib, "sig", "sign", "SHAKE-192f", key, b"m", b"", b"r" * 24)
    assert signed.startswith("ok " + (b"r" * 24).hex())


@pytest.mark.parametrize(
    ("mode", "words", "why"),
    [
        ("kem", ("keygen", 768, SEED), "seed length"),
        ("kem", ("encaps", 768, SEED, SEED), "key length"),
        ("kem", ("encaps", 768, bytes(1184), b"x"), "randomness length"),
        ("kem", ("decaps", 768, SEED, SEED), "key length"),
        ("kem", ("decaps", 768, bytes(2400), SEED), "ciphertext length"),
        ("kem", ("keygen", 44, SEED), "level"),
        ("kem", ("keygen", "x", SEED), "level"),
        ("kem", ("keygen", 1024, SEED * 2), "unsupported"),
        ("sig", ("keygen", 44, b""), "seed length"),
        ("sig", ("keygen", 87, SEED), "unsupported"),
        ("sig", ("sign", 44, SEED, b"", b"", SEED), "key length"),
        ("sig", ("sign", 44, bytes(2560), b"", b"", b""), "randomness length"),
        ("sig", ("verify", 44, SEED, b"", b"", b""), "key length"),
        ("sig", ("keygen", "SHA2-128s", SEED), "seed length"),
        ("sig", ("sign", "SHA2-128s", bytes(64), b"", b"", SEED), "randomness length"),
        ("sig", ("keygen", "SHA2-128x", SEED), "level"),
        ("sig", ("keygen", 44, "zz"), "hex"),
        ("sig", ("decaps", 44, SEED, SEED), "request"),
        ("sig", ("keygen", 44), "request"),
        ("sig", ("hello", "x"), "request"),
        ("sig", (), "request"),
    ],
)
def test_refusals(mode: str, words: tuple[object, ...], why: str) -> None:
    assert ask(FakeLib(), mode, *words) == f"err {why}"


def test_library_errors_are_refusals() -> None:
    assert ask(FakeLib(status=-1), "sig", "keygen", 44, SEED) == "err oqs_sig_keypair"


@pytest.mark.parametrize("draw", [16, 64])
def test_unexpected_use_of_randomness_is_an_error(draw: int) -> None:
    assert ask(FakeLib(draw=draw), "sig", "keygen", 44, SEED).startswith("err randomness")


def test_function_missing_from_an_older_library_is_unsupported() -> None:
    lib = FakeLib()
    del lib.OQS_KEM_keypair_derand
    assert ask(lib, "kem", "keygen", 768, SEED * 2) == "err unsupported"


def test_unknown_version() -> None:
    lib = FakeLib()
    lib.OQS_version = lambda: cast(bytes, None)
    assert adapter(lib).version() == "unknown"


def test_main_answers_each_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    opened: list[str] = []

    def cdll(name: str) -> FakeLib:
        opened.append(name)
        return FakeLib()

    monkeypatch.setattr("ctypes.CDLL", cdll)
    monkeypatch.setattr("sys.stdin", io.StringIO("hello\nnope\n"))
    liboqs.main(["sig", "/x/liboqs.so"])
    assert capsys.readouterr().out.splitlines()[1] == "err request"
    monkeypatch.setenv("PQLATTE_LIBOQS", "/env/liboqs.so")
    liboqs.main(["kem"])
    assert opened == ["/x/liboqs.so", "/env/liboqs.so"]


def test_main_says_why_it_cannot_start(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("PQLATTE_LIBOQS", raising=False)
    monkeypatch.setattr("ctypes.util.find_library", lambda _: None)
    for argv, why in (
        ([], "usage"),
        (["kem"], "liboqs not found"),
        (["kem", "/nonexistent.so"], "/nonexistent.so"),
    ):
        with pytest.raises(SystemExit) as exit_info:
            liboqs.main(argv)
        assert exit_info.value.code == 2
        assert why in capsys.readouterr().err


def test_bench() -> None:
    lib = FakeLib()
    ok, *numbers = ask(lib, "sig", "bench", 3, "keygen", 44, SEED).split()
    assert (ok, len(numbers)) == ("ok", 6)
    assert all(n.isdigit() for n in numbers)
    dk, c = bytes(2400), bytes(1088)
    assert ask(lib, "kem", "bench", 2, "decaps", 768, dk, c).startswith("ok ")
    assert len(lib.seen) == 2


@pytest.mark.parametrize(
    ("words", "why"),
    [
        (("bench",), "count"),
        (("bench", 0, "keygen", 44, SEED), "count"),
        (("bench", 1001, "keygen", 44, SEED), "count"),
        (("bench", "x", "keygen", 44, SEED), "count"),
        (("bench", 1, "keygen", 44, b""), "seed length"),
        (("bench", 1, "nope", 44), "request"),
        (("bench", 1, "bench", 1, "keygen", 44, SEED), "request"),
    ],
)
def test_bench_refusals(words: tuple[object, ...], why: str) -> None:
    assert ask(FakeLib(), "sig", *words) == f"err {why}"


def test_peak_memory_unknown_without_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*_: object, **__: object) -> str:
        raise FileNotFoundError

    monkeypatch.setattr("pathlib.Path.read_text", missing)
    assert ask(FakeLib(), "sig", "bench", 1, "keygen", 44, SEED).split()[3] == "0"
