"""Signed reports.

A signature is a file of its own next to the report, so the report stays what it was. It
is an in-toto statement in a DSSE envelope: other tools can read it, and nothing has to be
brought into a canonical form first. The statement names the file by its SHA-256.

One signer has two keys, Ed25519 and ML-DSA-65 (FIPS 204), and both sign the same bytes.
Both signatures have to be right: whoever breaks one algorithm still lacks the other, and
taking the post-quantum signature out of the file does not go unnoticed.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from pqlatte import __version__

PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE = "https://github.com/evkir/pqlatte/blob/main/docs/methodology/signing.md#v1"
SUFFIX = ".sig"


class SigningError(ValueError):
    """A key or signature that cannot be used, or a signature that is not right."""


# --- keys ------------------------------------------------------------------------


def _blocks(data: bytes, label: str) -> list[bytes]:
    """The PEM blocks of a key file. Text around them is ignored, as OpenSSL does."""
    end = f"-----END {label}-----".encode()
    begin = f"-----BEGIN {label}-----".encode()
    parts = data.split(begin)[1:]
    if any(end not in p for p in parts):
        raise SigningError(f"a {label} block has no end")
    return [begin + p.partition(end)[0] + end + b"\n" for p in parts]


@dataclass(frozen=True)
class PublicKeys:
    ed25519: Ed25519PublicKey
    mldsa65: MLDSA65PublicKey

    def _der(self) -> tuple[bytes, bytes]:
        spki = pem.PublicFormat.SubjectPublicKeyInfo
        return (
            self.ed25519.public_bytes(pem.Encoding.DER, spki),
            self.mldsa65.public_bytes(pem.Encoding.DER, spki),
        )

    @property
    def key_ids(self) -> tuple[str, str]:
        """SHA-256 of each key, as ``openssl pkey -pubin -outform DER | sha256sum``."""
        ed, ml = self._der()
        return hashlib.sha256(ed).hexdigest(), hashlib.sha256(ml).hexdigest()

    @property
    def fingerprint(self) -> str:
        """One value for both keys, to compare by voice or on paper."""
        return hashlib.sha256(b"".join(self._der())).hexdigest()

    def to_pem(self) -> bytes:
        spki = pem.PublicFormat.SubjectPublicKeyInfo
        return self.ed25519.public_bytes(pem.Encoding.PEM, spki) + self.mldsa65.public_bytes(
            pem.Encoding.PEM, spki
        )

    @classmethod
    def from_pem(cls, data: bytes) -> "PublicKeys":
        if b"PRIVATE KEY-----" in data:
            raise SigningError("this is the private key: verify with the public one")
        try:
            keys = [pem.load_pem_public_key(b) for b in _blocks(data, "PUBLIC KEY")]
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise SigningError(f"not a public key: {exc}") from None
        match keys:
            case [Ed25519PublicKey() as ed, MLDSA65PublicKey() as ml]:
                return cls(ed, ml)
        raise SigningError("a public key file has an Ed25519 key and then an ML-DSA-65 key")


@dataclass(frozen=True)
class PrivateKeys:
    ed25519: Ed25519PrivateKey
    mldsa65: MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> "PrivateKeys":
        try:
            return cls(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate())
        except UnsupportedAlgorithm:
            raise SigningError(
                "this build of the Python package cryptography has no ML-DSA"
            ) from None

    @property
    def public(self) -> PublicKeys:
        return PublicKeys(self.ed25519.public_key(), self.mldsa65.public_key())

    def to_pem(self, passphrase: bytes | None) -> bytes:
        how = pem.BestAvailableEncryption(passphrase) if passphrase else pem.NoEncryption()
        form = (pem.Encoding.PEM, pem.PrivateFormat.PKCS8, how)
        return self.ed25519.private_bytes(*form) + self.mldsa65.private_bytes(*form)

    @classmethod
    def from_pem(cls, data: bytes, passphrase: bytes | None) -> "PrivateKeys":
        label = "ENCRYPTED PRIVATE KEY" if is_encrypted(data) else "PRIVATE KEY"
        secret = passphrase if is_encrypted(data) else None
        try:
            keys = [pem.load_pem_private_key(b, secret) for b in _blocks(data, label)]
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise SigningError(f"cannot read the private key: {exc}") from None
        match keys:
            case [Ed25519PrivateKey() as ed, MLDSA65PrivateKey() as ml]:
                return cls(ed, ml)
        raise SigningError("a private key file has an Ed25519 key and then an ML-DSA-65 key")


def is_encrypted(data: bytes) -> bool:
    return b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data


# --- the signature file ----------------------------------------------------------


class _Model(BaseModel):
    # Fields that a later version or another tool adds are no reason to refuse.
    model_config = ConfigDict(frozen=True, extra="ignore")


class _Digest(_Model):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class _Subject(_Model):
    name: str
    digest: _Digest


class _Predicate(_Model):
    signed_at: AwareDatetime
    signer: str | None = None
    tool: str = ""


class _Statement(_Model):
    type_: Literal["https://in-toto.io/Statement/v1"] = Field(alias="_type")
    subject: tuple[_Subject] = Field(description="Exactly one file")
    predicate_type: str = Field(alias="predicateType")
    predicate: _Predicate


class _Signature(_Model):
    keyid: str = ""
    sig: str


class _Envelope(_Model):
    payload_type: str = Field(alias="payloadType")
    payload: str
    signatures: tuple[_Signature, ...]


@dataclass(frozen=True)
class Signed:
    """What the signer stated. The time and the name are the signer's own words."""

    name: str  # of the file when it was signed
    signed_at: datetime
    signer: str | None


def _pae(payload: bytes) -> bytes:
    """The bytes that DSSE signs."""
    kind = PAYLOAD_TYPE.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _unbase64(text: str) -> bytes:
    """DSSE allows both alphabets."""
    try:
        return base64.b64decode(text.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        raise SigningError("the signature file has a value that is not base64") from None


def sign(
    data: bytes,
    name: str,
    keys: PrivateKeys,
    signer: str | None = None,
    now: datetime | None = None,
) -> str:
    """The signature file for ``data``."""
    predicate = {
        "signed_at": (now or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds"),
        "tool": f"pqlatte {__version__}",
    }
    if signer is not None:
        predicate["signer"] = signer
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(data).hexdigest()}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }
    payload = json.dumps(statement, ensure_ascii=False).encode()
    message = _pae(payload)
    made = (keys.ed25519.sign(message), keys.mldsa65.sign(message))
    envelope = {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode(),
        "signatures": [
            {"keyid": key_id, "sig": base64.b64encode(sig).decode()}
            for key_id, sig in zip(keys.public.key_ids, made, strict=True)
        ],
    }
    return json.dumps(envelope, indent=2) + "\n"


def _made_by(
    key: Ed25519PublicKey | MLDSA65PublicKey, message: bytes, sigs: Sequence[bytes]
) -> bool:
    for sig in sigs:
        try:
            key.verify(sig, message)
        except InvalidSignature:
            continue
        return True
    return False


def verify(data: bytes, signature: bytes, keys: PublicKeys) -> Signed:
    """Raise SigningError unless both keys signed exactly this file.

    Key ids in the file are not looked at: nobody signed them.
    """
    try:
        envelope = _Envelope.model_validate_json(signature)
    except ValidationError:
        raise SigningError("not a signature file") from None
    if envelope.payload_type != PAYLOAD_TYPE:
        raise SigningError(f"a signature of another kind: {envelope.payload_type}")
    payload = _unbase64(envelope.payload)
    sigs = [_unbase64(s.sig) for s in envelope.signatures]
    message = _pae(payload)
    good = {
        "Ed25519": _made_by(keys.ed25519, message, sigs),
        "ML-DSA-65": _made_by(keys.mldsa65, message, sigs),
    }
    if not any(good.values()):
        raise SigningError("not signed with this key, or changed since")
    if bad := [name for name, ok in good.items() if not ok]:
        raise SigningError(f"the {bad[0]} signature is missing or wrong")
    try:
        statement = _Statement.model_validate_json(payload)
    except ValidationError:
        raise SigningError("this key signed something that is not a statement") from None
    if statement.predicate_type != PREDICATE_TYPE:
        raise SigningError(f"this key signed another kind of statement: {statement.predicate_type}")
    (subject,) = statement.subject
    if subject.digest.sha256 != hashlib.sha256(data).hexdigest():
        raise SigningError(f"the signature is right, but for another file ({subject.name!r})")
    return Signed(subject.name, statement.predicate.signed_at, statement.predicate.signer)
