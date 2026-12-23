"""The adapter against a stand-in for libcrypto; the lab runs it against the real one."""

import ctypes
import io
from typing import Any, cast

import pytest

from pqlatte.adapters import openssl
from pqlatte.adapters._serve import KEM_SIZES, SIG_SIZES, answer
from pqlatte.adapters.openssl import KEYPAIR, PUBLIC, OpenSSL, params

SEED = bytes(range(32))


def read(array: Any) -> dict[str, bytes | int]:
    """An OSSL_PARAM array as the library would see it."""
    out: dict[str, bytes | int] = {}
    for p in array or ():
        if p.key is None:
            break
        raw = ctypes.string_at(p.data, p.size)
        out[p.key.decode()] = int.from_bytes(raw, "little") if p.type == 1 else raw
    return out


class FakeLib:
    """The EVP functions the adapter calls, recording what they were given."""

    def __init__(self, fail: str = "", known: bool = True) -> None:
        self.seen: dict[str, Any] = {}
        self.open = 0  # contexts and keys not freed yet
        self.errors_cleared = 0

        def step(name: str, *args: Any) -> int:
            self.seen[name] = args
            return 0 if name == fail else 1

        def context(kind: str) -> Any:
            def new(_: None, what: Any, __: None) -> int | None:
                self.seen[kind] = what
                self.open += known
                return 11 if known else None

            return new

        def freed(_: object) -> None:
            self.open -= 1

        def made(name: str, ref: Any, *args: Any) -> int:
            done = step(name, *args)
            self.open += done
            ref._obj.value = 5 * done
            return done

        def written(out: Any, size: Any, data: bytes) -> None:
            ctypes.memmove(out, data, len(data))
            size._obj.value = len(data)

        def octets(_: Any, name: bytes, out: Any, size: int, got: Any) -> int:
            written(out, got, name[:3].ljust(size, b"."))
            return step("get", name)

        def encapsulate(_: Any, c: Any, c_len: Any, k: Any, k_len: Any) -> int:
            written(c, c_len, b"C" * c_len._obj.value)
            written(k, k_len, b"K" * 32)
            return step("encapsulate")

        def decapsulate(_: Any, k: Any, k_len: Any, c: bytes, size: int) -> int:
            written(k, k_len, b"D" * 32)
            return step("decapsulate", c, size)

        def sign(_: Any, sig: Any, size: Any, msg: bytes, n: int) -> int:
            written(sig, size, b"S" * 40)
            return step("sign", msg, n)

        def cleared() -> None:
            self.errors_cleared += 1

        self.OpenSSL_version = lambda _: b"3.9.9"
        self.ERR_clear_error = cleared
        self.EVP_PKEY_CTX_new_from_name = context("name")
        self.EVP_PKEY_CTX_new_from_pkey = context("pkey")
        self.EVP_PKEY_CTX_free = freed
        self.EVP_PKEY_free = freed
        self.EVP_PKEY_fromdata_init = lambda _: step("fromdata_init")
        self.EVP_PKEY_fromdata = lambda _, ref, kind, p: made("fromdata", ref, kind, read(p))
        self.EVP_PKEY_keygen_init = lambda _: step("keygen_init")
        self.EVP_PKEY_CTX_set_params = lambda _, p: step("set_params", read(p))
        self.EVP_PKEY_generate = lambda _, ref: made("generate", ref)
        self.EVP_PKEY_get_octet_string_param = octets
        self.EVP_PKEY_encapsulate_init = lambda _, p: step("encapsulate_init", read(p))
        self.EVP_PKEY_encapsulate = encapsulate
        self.EVP_PKEY_decapsulate_init = lambda _, p: step("decapsulate_init")
        self.EVP_PKEY_decapsulate = decapsulate
        self.EVP_SIGNATURE_fetch = lambda _, name, __: (
            step("fetch", name) and (7 if known else None)
        )
        self.EVP_PKEY_sign_message_init = lambda _, alg, p: step("sign_init", alg, read(p))
        self.EVP_PKEY_sign = sign
        self.EVP_PKEY_verify_message_init = lambda _, alg, p: step("verify_init", alg, read(p))
        self.EVP_PKEY_verify = lambda _, sig, n, msg, m: step("verify", sig, n, msg, m)


def ask(lib: FakeLib, mode: str, *words: object) -> str:
    text = " ".join((w.hex() or "-") if isinstance(w, bytes) else str(w) for w in words)
    out = answer(OpenSSL(cast(ctypes.CDLL, lib)), mode, text)
    assert lib.open == 0, "a key or a context was not freed"
    return out


def test_params() -> None:
    values = params(context_string=b"", test_entropy=SEED, deterministic=1)
    assert read(values) == {"context-string": b"", "test-entropy": SEED, "deterministic": 1}
    assert values[3].key is None


def test_hello() -> None:
    assert (
        ask(FakeLib(), "kem", "hello") == "pqlatte-kem-harness/1 scheme=ml-kem impl=openssl-3.9.9"
    )


def test_unknown_version() -> None:
    lib = FakeLib()
    lib.OpenSSL_version = lambda _: cast(bytes, None)
    assert OpenSSL(cast(ctypes.CDLL, lib)).version() == "unknown"


def test_kem_keygen() -> None:
    lib, (ek, dk, _) = FakeLib(), KEM_SIZES["768"]
    ok, got_ek, got_dk = ask(lib, "kem", "keygen", 768, SEED * 2).split()
    assert (ok, len(got_ek), len(got_dk)) == ("ok", 2 * ek, 2 * dk)
    assert (got_ek[:6], got_dk[:6]) == (b"pub".hex(), b"pri".hex())
    assert lib.seen["name"] == b"ML-KEM-768"
    assert lib.seen["set_params"] == ({"seed": SEED * 2},)


def test_kem_encaps_and_decaps() -> None:
    lib = FakeLib()
    ok, c, k = ask(lib, "kem", "encaps", 512, b"public", SEED).split()
    assert (ok, len(c), k) == ("ok", 2 * KEM_SIZES["512"][2], (b"K" * 32).hex())
    assert lib.seen["fromdata"] == (PUBLIC, {"pub": b"public"})
    assert lib.seen["encapsulate_init"] == ({"ikme": SEED},)
    assert ask(lib, "kem", "decaps", 512, b"private", b"short") == f"ok {(b'D' * 32).hex()}"
    assert lib.seen["fromdata"] == (KEYPAIR, {"priv": b"private"})
    assert lib.seen["decapsulate"] == (b"short", 5)  # the length is the library's business


def test_ml_dsa() -> None:
    lib = FakeLib()
    assert ask(lib, "sig", "keygen", 44, SEED).startswith("ok ")
    assert lib.seen["name"] == b"ML-DSA-44"
    signed = ask(lib, "sig", "sign", 44, b"private", b"msg", b"ctx", SEED)
    assert signed == f"ok {(b'S' * 40).hex()}"
    assert lib.seen["sign_init"] == (7, {"context-string": b"ctx", "test-entropy": SEED})
    assert ask(lib, "sig", "verify", 44, b"public", b"msg", b"", b"sig") == "ok 01"
    assert lib.seen["verify"] == (b"sig", 3, b"msg", 3)
    assert ask(FakeLib(fail="verify"), "sig", "verify", 44, b"p", b"m", b"", b"s") == "ok 00"


def test_slh_dsa_signs_deterministically_without_randomness() -> None:
    lib = FakeLib()
    assert ask(lib, "sig", "sign", "SHAKE-192f", b"private", b"m", b"", b"").startswith("ok ")
    assert lib.seen["fetch"] == (b"SLH-DSA-SHAKE-192f",)
    assert lib.seen["sign_init"][1] == {"context-string": b"", "deterministic": 1}
    assert ask(lib, "sig", "sign", "SHAKE-192f", b"k", b"m", b"", b"r" * 24).startswith("ok ")
    assert lib.seen["sign_init"][1]["test-entropy"] == b"r" * 24


@pytest.mark.parametrize(
    ("mode", "words", "why"),
    [
        ("kem", ("keygen", 768, b""), "seed length"),  # OpenSSL would draw a random key
        ("kem", ("keygen", 44, SEED), "level"),
        ("kem", ("decaps", 44, SEED, SEED), "level"),
        ("sig", ("sign", 44, SEED, b"", b"", b""), "randomness length"),
        ("sig", ("sign", "SHA2-128s", SEED, b"", b"", SEED), "randomness length"),
        ("sig", ("verify", 768, SEED, b"", b"", b""), "level"),
    ],
)
def test_refusals(mode: str, words: tuple[object, ...], why: str) -> None:
    assert ask(FakeLib(), mode, *words) == f"err {why}"


@pytest.mark.parametrize(
    ("fail", "words"),
    [
        ("fromdata", ("encaps", 768, SEED, SEED)),
        ("encapsulate_init", ("encaps", 768, SEED, SEED)),
        ("decapsulate", ("decaps", 768, SEED, SEED)),
        ("set_params", ("keygen", 768, SEED)),
        ("generate", ("keygen", 768, SEED)),
    ],
)
def test_library_errors_are_refusals_and_do_not_pile_up(
    fail: str, words: tuple[object, ...]
) -> None:
    lib = FakeLib(fail=fail)
    assert ask(lib, "kem", *words).startswith("err evp_pkey_")
    assert lib.errors_cleared == 1


def test_a_library_without_the_algorithm() -> None:
    assert ask(FakeLib(known=False), "kem", "keygen", 768, SEED) == "err unsupported"
    lib = FakeLib()
    lib.EVP_SIGNATURE_fetch = lambda *_: None
    assert ask(lib, "sig", "verify", 44, b"p", b"", b"", b"") == "err unsupported"
    del lib.EVP_PKEY_sign_message_init  # new in OpenSSL 3.4
    lib.EVP_SIGNATURE_fetch = lambda *_: 7
    assert ask(lib, "sig", "sign", 44, b"k", b"", b"", SEED) == "err unsupported"


def test_bench() -> None:
    ok, *numbers = ask(FakeLib(), "kem", "bench", 3, "keygen", 768, SEED).split()
    assert (ok, len(numbers)) == ("ok", 6)


def test_main(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    opened: list[str] = []

    def cdll(name: str) -> FakeLib:
        opened.append(name)
        if name == "missing":
            raise OSError("missing: no such file")
        return FakeLib()

    monkeypatch.setattr("ctypes.CDLL", cdll)
    monkeypatch.setattr("sys.stdin", io.StringIO("hello\n"))
    monkeypatch.setenv("PQLATTE_LIBCRYPTO", "/env/libcrypto.so")
    openssl.main(["sig"])
    assert "impl=openssl-3.9.9" in capsys.readouterr().out
    assert opened == ["/env/libcrypto.so"]
    monkeypatch.delenv("PQLATTE_LIBCRYPTO")
    monkeypatch.setattr("ctypes.util.find_library", lambda _: None)
    for argv, why in ((["kem"], "libcrypto not found"), (["kem", "missing"], "no such file")):
        with pytest.raises(SystemExit):
            openssl.main(argv)
        assert why in capsys.readouterr().err


def test_sizes_cover_both_families() -> None:
    assert set(KEM_SIZES) == {"512", "768", "1024"}
    assert len(SIG_SIZES) == 15
