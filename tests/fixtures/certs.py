"""Throwaway certificates for tests."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)

type Key = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey
type Issued = tuple[x509.Certificate, Key]


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(  # noqa: PLR0917 - test helper
    cn: str,
    key: Key,
    issuer: Issued | None = None,
    days: tuple[int, int] = (-1, 30),
    san: tuple[str, ...] = (),
    pss: bool = False,
) -> Issued:
    parent, signer = issuer or (None, key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(parent.subject if parent else name(cn))
        .public_key(key.public_key())
        .serial_number(0xABC)
        .not_valid_before(NOW + timedelta(days=days[0]))
        .not_valid_after(NOW + timedelta(days=days[1]))
    )
    if san:
        names = [x509.IPAddress(ip_address(n)) if n[0].isdigit() else x509.DNSName(n) for n in san]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    if isinstance(signer, ed25519.Ed25519PrivateKey):
        return builder.sign(signer, None), key
    if pss and isinstance(signer, rsa.RSAPrivateKey):
        scheme = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        return builder.sign(signer, hashes.SHA256(), rsa_padding=scheme), key
    return builder.sign(signer, hashes.SHA256()), key


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
