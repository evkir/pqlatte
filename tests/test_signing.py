import base64
import hashlib
import json
import os
import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from pqlatte import signing
from pqlatte.signing import PrivateKeys, PublicKeys, SigningError, sign, verify

KEYS = PrivateKeys.generate()
OTHER = PrivateKeys.generate()
DATA = b'{"floor": "negotiated"}\n'
NOW = datetime(2026, 12, 25, 4, 0, tzinfo=UTC)


def envelope(**change: Any) -> dict[str, Any]:
    made: dict[str, Any] = json.loads(sign(DATA, "scan.json", KEYS, "ACME", NOW))
    return made | change


def check(raw: dict[str, Any], data: bytes = DATA) -> signing.Signed:
    return verify(data, json.dumps(raw).encode(), KEYS.public)


def signed_payload(payload: bytes, keys: PrivateKeys = KEYS) -> dict[str, Any]:
    message = signing._pae(payload)
    sigs = (keys.ed25519.sign(message), keys.mldsa65.sign(message))
    return envelope(
        payload=base64.b64encode(payload).decode(),
        signatures=[{"sig": base64.b64encode(s).decode()} for s in sigs],
    )


def test_round_trip() -> None:
    signed = check(envelope())
    assert (signed.name, signed.signer, signed.signed_at) == ("scan.json", "ACME", NOW)
    assert verify(DATA, sign(DATA, "x", KEYS).encode(), KEYS.public).signer is None


def test_the_encoding_is_the_one_of_dsse() -> None:
    """The example in the DSSE specification, with our payload type."""
    kind = b"application/vnd.in-toto+json"
    assert signing._pae(b"hello world") == b"DSSEv1 28 " + kind + b" 11 hello world"


def test_a_changed_report() -> None:
    with pytest.raises(SigningError, match=r"for another file \('scan.json'\)"):
        check(envelope(), DATA.replace(b"negotiated", b"verified"))


def test_another_signer() -> None:
    made = sign(DATA, "scan.json", OTHER).encode()
    with pytest.raises(SigningError, match="not signed with this key"):
        verify(DATA, made, KEYS.public)


@pytest.mark.parametrize(("keep", "lost"), [(0, "ML-DSA-65"), (1, "Ed25519")])
def test_one_signature_is_not_enough(keep: int, lost: str) -> None:
    whole = envelope()
    with pytest.raises(SigningError, match=f"the {lost} signature is missing or wrong"):
        check(whole | {"signatures": whole["signatures"][keep : keep + 1]})
    # The other half made by somebody else, under the key id of the right one.
    forged = json.loads(sign(DATA, "scan.json", OTHER, "ACME", NOW))["signatures"]
    forged[keep] = whole["signatures"][keep]
    forged[1 - keep]["keyid"] = whole["signatures"][1 - keep]["keyid"]
    with pytest.raises(SigningError, match=f"the {lost} signature is missing or wrong"):
        check(whole | {"signatures": forged})


def test_a_changed_statement() -> None:
    whole = envelope()
    payload = base64.b64decode(whole["payload"]).replace(b"ACME", b"EVIL")
    with pytest.raises(SigningError, match="not signed with this key, or changed"):
        check(whole | {"payload": base64.b64encode(payload).decode()})


def test_key_ids_and_foreign_signatures_do_not_matter() -> None:
    whole = envelope()
    foreign = {"keyid": KEYS.public.key_ids[0], "sig": "AAAA"}
    sigs = [foreign, *({"sig": s["sig"]} for s in reversed(whole["signatures"]))]
    assert check(whole | {"signatures": sigs}).signer == "ACME"


def test_both_base64_alphabets() -> None:
    whole = envelope()
    url = [{"sig": s["sig"].replace("+", "-").replace("/", "_")} for s in whole["signatures"]]
    assert check(whole | {"signatures": url}).signer == "ACME"


def statement(edit: Callable[[dict[str, Any]], object]) -> dict[str, Any]:
    raw = json.loads(base64.b64decode(envelope()["payload"]))
    edit(raw)
    return signed_payload(json.dumps(raw).encode())


@pytest.mark.parametrize(
    ("raw", "why"),
    [
        ({}, "not a signature file"),
        (envelope(payloadType="application/json"), "a signature of another kind"),
        (envelope(payload="%%"), "not base64"),
        (envelope(signatures=[]), "not signed with this key"),
        (signed_payload(b"hello"), "not a statement"),
        (statement(lambda s: s["predicate"].pop("signed_at")), "not a statement"),
        (statement(lambda s: s.update(predicateType="https://x")), "another kind of statement"),
        (statement(lambda s: s["subject"].append(s["subject"][0])), "not a statement"),
    ],
)
def test_what_is_refused(raw: dict[str, Any], why: str) -> None:
    with pytest.raises(SigningError, match=why):
        check(raw)


def test_keys_survive_a_file() -> None:
    for passphrase in (None, b"secret"):
        saved = KEYS.to_pem(passphrase)
        assert signing.is_encrypted(saved) is (passphrase is not None)
        again = PrivateKeys.from_pem(b"a comment\n" + saved, passphrase)
        assert again.public.key_ids == KEYS.public.key_ids
    public = PublicKeys.from_pem(KEYS.public.to_pem())
    assert public.fingerprint == KEYS.public.fingerprint != OTHER.public.fingerprint


def test_keys_that_cannot_be_used() -> None:
    private, public = KEYS.to_pem(None), KEYS.public.to_pem()
    half = public.partition(b"-----END PUBLIC KEY-----\n")
    for data, why in [
        (private, "this is the private key"),
        (b"", "an Ed25519 key and then an ML-DSA-65 key"),
        (half[0] + half[1], "an Ed25519 key and then an ML-DSA-65 key"),
        (public[:-40], "has no end"),
        (public.replace(b"MCow", b"AAAA"), "not a public key"),
    ]:
        with pytest.raises(SigningError, match=why):
            PublicKeys.from_pem(data)
    with pytest.raises(SigningError, match="cannot read the private key"):
        PrivateKeys.from_pem(KEYS.to_pem(b"secret"), b"wrong")
    with pytest.raises(SigningError, match="cannot read the private key"):
        PrivateKeys.from_pem(KEYS.to_pem(b"secret"), None)
    with pytest.raises(SigningError, match="an Ed25519 key and then"):
        PrivateKeys.from_pem(public, None)


def openssl35() -> str | None:
    path = os.environ.get("PQLATTE_OPENSSL") or shutil.which("openssl")
    if path is None:
        return None
    listed = subprocess.run(
        [path, "list", "-signature-algorithms"], capture_output=True, text=True, check=False
    )
    return path if "ML-DSA-65" in listed.stdout else None


@pytest.mark.skipif(openssl35() is None, reason="needs OpenSSL 3.5+")
def test_openssl_agrees(tmp_path: Path) -> None:
    """The steps in docs/methodology/signing.md for a reader without PQLatte."""
    openssl = openssl35()
    assert openssl is not None
    whole = envelope()
    (tmp_path / "message").write_bytes(signing._pae(base64.b64decode(whole["payload"])))
    blocks = signing._blocks(KEYS.public.to_pem(), "PUBLIC KEY")
    for block, sig, key_id in zip(blocks, whole["signatures"], KEYS.public.key_ids, strict=True):
        (tmp_path / "key").write_bytes(block)
        (tmp_path / "sig").write_bytes(base64.b64decode(sig["sig"]))
        args = "pkeyutl -verify -pubin -inkey key -rawin -in message -sigfile sig"
        done = subprocess.run(
            [openssl, *args.split()], cwd=tmp_path, capture_output=True, text=True, check=False
        )
        assert "Signature Verified Successfully" in done.stdout, done.stderr
        der = subprocess.run(
            [openssl, "pkey", "-pubin", "-in", "key", "-outform", "DER"],
            cwd=tmp_path,
            capture_output=True,
            check=True,
        )
        assert hashlib.sha256(der.stdout).hexdigest() == key_id
