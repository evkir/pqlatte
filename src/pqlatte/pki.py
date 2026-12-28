"""X.509 certificates: what a server's chain is made of and what is wrong with it.

Pure model, no I/O. Algorithms are named from their OIDs, so a certificate is
identified even if the ``cryptography`` library cannot use its key.
"""

import ipaddress
from collections.abc import Sequence
from datetime import datetime
from enum import StrEnum
from itertools import pairwise

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, ConfigDict, Field

# NIST SP 800-131A: less than 112 bits of security is disallowed for signatures.
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224

_NIST_SIGNATURES = "2.16.840.1.101.3.4.3"
_SLH_DSA_SETS = [
    f"SLH-DSA-{family}-{size}{kind}"
    for family in ("SHA2", "SHAKE")
    for size in (128, 192, 256)
    for kind in ("s", "f")
]
# FIPS 204 and FIPS 205 algorithms: the same OID names the key and the signature.
PQ_OIDS: dict[str, str] = {
    f"{_NIST_SIGNATURES}.{n}": name
    for n, name in enumerate(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", *_SLH_DSA_SETS], start=17)
}

_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_FIXED_BITS = {"Ed25519": 256, "Ed448": 456}

_RSA_PSS = "1.2.840.113549.1.1.10"
# Signature OID -> (family, hash).
_SIGNATURE_OIDS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.2": ("RSA", "MD2"),
    "1.2.840.113549.1.1.4": ("RSA", "MD5"),
    "1.2.840.113549.1.1.5": ("RSA", "SHA-1"),
    "1.3.14.3.2.29": ("RSA", "SHA-1"),
    "1.2.840.113549.1.1.14": ("RSA", "SHA-224"),
    "1.2.840.113549.1.1.11": ("RSA", "SHA-256"),
    "1.2.840.113549.1.1.12": ("RSA", "SHA-384"),
    "1.2.840.113549.1.1.13": ("RSA", "SHA-512"),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"),
    "1.2.840.10045.4.3.1": ("ECDSA", "SHA-224"),
    "1.2.840.10045.4.3.2": ("ECDSA", "SHA-256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "SHA-384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "SHA-512"),
    "1.2.840.10040.4.3": ("DSA", "SHA-1"),
    f"{_NIST_SIGNATURES}.1": ("DSA", "SHA-224"),
    f"{_NIST_SIGNATURES}.2": ("DSA", "SHA-256"),
}
_HASH_NAMES = {
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}
BROKEN_HASHES = frozenset({"MD2", "MD5", "SHA-1"})


class Weakness(StrEnum):
    KEY = "key"
    SIGNATURE = "signature"
    VALIDITY = "validity"


class Problem(BaseModel):
    """A weakness of one certificate of a chain."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    weakness: Weakness
    position: int = Field(description="In the chain. 0 is the certificate of the server.")
    detail: str


class Certificate(BaseModel):
    """The facts of one certificate that matter for a cryptographic inventory."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject: str
    issuer: str
    serial: str = Field(description="In hexadecimal.")
    not_before: datetime
    not_after: datetime
    names: tuple[str, ...] = Field(description="DNS names and addresses in subjectAltName.")
    key: str = Field(description="Family, or post-quantum parameter set. unknown: see key_oid.")
    key_oid: str
    key_bits: int | None = Field(description="Null: the key could not be read.")
    curve: str | None
    signature: str
    signature_oid: str
    signature_hash: str | None
    sha256: str = Field(description="Of the certificate in DER.")

    @property
    def self_issued(self) -> bool:
        return self.subject == self.issuer

    @property
    def pq_key(self) -> bool:
        return self.key_oid in PQ_OIDS

    @property
    def pq_signature(self) -> bool:
        return self.signature_oid in PQ_OIDS

    @property
    def key_name(self) -> str:
        if self.pq_key or self.key in _FIXED_BITS:
            return self.key
        if self.key == "unknown":
            return f"unknown key {self.key_oid}"
        if self.key == "EC":
            return f"EC {self.curve or 'unknown curve'}"
        return f"{self.key}-{self.key_bits or '?'}"

    @property
    def signature_name(self) -> str:
        if self.signature == "unknown":
            return f"unknown signature {self.signature_oid}"
        return f"{self.signature}/{self.signature_hash}" if self.signature_hash else self.signature


def _names(cert: x509.Certificate) -> tuple[str, ...]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    dns = san.get_values_for_type(x509.DNSName)
    return (*dns, *(str(ip) for ip in san.get_values_for_type(x509.IPAddress)))


def _key_facts(cert: x509.Certificate) -> tuple[int | None, str | None]:
    """Size and curve of the key, as far as the library can read it."""
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return None, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.key_size, key.curve.name
    bits = getattr(key, "key_size", None)  # RSA and DSA; the others have a fixed size
    return (bits if isinstance(bits, int) else None), None


def _signature_facts(cert: x509.Certificate) -> tuple[str, str | None]:
    oid = cert.signature_algorithm_oid.dotted_string
    if oid in PQ_OIDS:
        return PQ_OIDS[oid], None
    if oid in _SIGNATURE_OIDS:
        return _SIGNATURE_OIDS[oid]
    if oid == _RSA_PSS:
        try:
            algorithm = cert.signature_hash_algorithm
        except UnsupportedAlgorithm:
            algorithm = None
        return "RSA-PSS", _HASH_NAMES.get(algorithm.name, algorithm.name) if algorithm else None
    return _KEY_OIDS.get(oid, "unknown"), None


def describe(cert: x509.Certificate) -> Certificate:
    """Raises ValueError if the certificate is malformed."""
    try:
        names = _names(cert)
    except (x509.DuplicateExtension, x509.UnsupportedGeneralNameType) as exc:
        raise ValueError(str(exc)) from None
    key_oid = cert.public_key_algorithm_oid.dotted_string
    family = PQ_OIDS.get(key_oid) or _KEY_OIDS.get(key_oid, "unknown")
    bits, curve = _key_facts(cert)
    signature, signature_hash = _signature_facts(cert)
    return Certificate(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=f"{cert.serial_number:x}",
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        names=names,
        key=family,
        key_oid=key_oid,
        key_bits=bits or _FIXED_BITS.get(family),
        curve=curve,
        signature=signature,
        signature_oid=cert.signature_algorithm_oid.dotted_string,
        signature_hash=signature_hash,
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
    )


def load_chain(pems: Sequence[str]) -> tuple[x509.Certificate, ...]:
    return tuple(x509.load_pem_x509_certificate(p.encode("ascii")) for p in pems)


def _key_problem(c: Certificate) -> str | None:
    minimum = {"RSA": MIN_RSA_BITS, "RSA-PSS": MIN_RSA_BITS, "DSA": MIN_RSA_BITS, "EC": MIN_EC_BITS}
    need = minimum.get(c.key)
    if need is None or c.key_bits is None or c.key_bits >= need:
        return None
    return f"{c.key_name} key, at least {need} bits needed"


def problems(chain: Sequence[Certificate], now: datetime) -> list[Problem]:
    """Weaknesses a client should not accept, whoever issued the chain."""
    found = []
    for i, c in enumerate(chain):
        if detail := _key_problem(c):
            found.append(Problem(weakness=Weakness.KEY, position=i, detail=detail))
        # Nobody relies on the signature a root puts on itself. A self-signed
        # server certificate is trusted by its key in the same way.
        if c.signature_hash in BROKEN_HASHES and not c.self_issued:
            detail = f"signed with {c.signature_name}"
            found.append(Problem(weakness=Weakness.SIGNATURE, position=i, detail=detail))
        if now > c.not_after:
            detail = f"expired on {c.not_after:%Y-%m-%d}"
            found.append(Problem(weakness=Weakness.VALIDITY, position=i, detail=detail))
        elif now < c.not_before:
            detail = f"not valid before {c.not_before:%Y-%m-%d}"
            found.append(Problem(weakness=Weakness.VALIDITY, position=i, detail=detail))
    return found


def unknown_strength(chain: Sequence[Certificate]) -> list[str]:
    """What could not be judged, so a chain with any of it must not pass."""
    out = []
    for i, c in enumerate(chain):
        if c.key == "unknown" or (not c.pq_key and c.key_bits is None):
            out.append(f"certificate {i}: strength of {c.key_name} not known")
        if c.signature == "unknown" or (c.signature == "RSA-PSS" and c.signature_hash is None):
            out.append(f"certificate {i}: strength of {c.signature_name} not known")
    return out


def link_remarks(chain: Sequence[x509.Certificate]) -> list[str]:
    """Whether each certificate is signed by the next one the server sent."""
    out = []
    for i, (cert, issuer) in enumerate(pairwise(chain)):
        if cert.issuer != issuer.subject:
            out.append(f"certificate {i} is not issued by certificate {i + 1}")
            continue
        try:
            cert.verify_directly_issued_by(issuer)
        except InvalidSignature:
            out.append(f"certificate {i} has a bad signature")
        except (UnsupportedAlgorithm, ValueError, TypeError):
            out.append(f"signature of certificate {i} not checked: unsupported algorithm")
    return out


def covers(cert: Certificate, host: str) -> bool:
    """RFC 9525 matching against subjectAltName only; the common name is ignored."""
    try:
        return str(ipaddress.ip_address(host)) in cert.names
    except ValueError:
        pass
    host = host.lower().removesuffix(".")
    parent = host.partition(".")[2]
    return any(n.lower() in {host, f"*.{parent}"} for n in cert.names if n)


def pq_summary(chain: Sequence[Certificate]) -> str:
    """How much of the chain a quantum attacker could not forge.

    A root's own signature does not count, its key does. An algorithm that is
    not known (a composite, for example) is never called classical.
    """
    if any("unknown" in {c.key, c.signature} for c in chain):
        return "not fully recognised"
    parts = [c.pq_key for c in chain] + [c.pq_signature for c in chain if not c.self_issued]
    if all(parts):
        return "post-quantum"
    return "partly post-quantum" if any(parts) else "classical"
