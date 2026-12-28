"""TLS protocol versions and cipher suites: what they are and what is wrong with them."""

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Version(StrEnum):
    SSL3 = "ssl3"
    TLS1_0 = "tls1.0"
    TLS1_1 = "tls1.1"
    TLS1_2 = "tls1.2"
    TLS1_3 = "tls1.3"

    @property
    def label(self) -> str:
        return "SSL 3.0" if self is Version.SSL3 else f"TLS {self.number}"

    @property
    def number(self) -> str:
        return "3.0" if self is Version.SSL3 else self.value.removeprefix("tls")

    @property
    def deprecated(self) -> bool:
        """RFC 7568 (SSL 3.0) and RFC 8996 (TLS 1.0 and 1.1): must not be used."""
        return self in {Version.SSL3, Version.TLS1_0, Version.TLS1_1}


class Weakness(StrEnum):
    NO_ENCRYPTION = "no-encryption"
    ANONYMOUS = "anonymous"
    CIPHER = "cipher"


class Suite(BaseModel):
    """One cipher suite, in the words of `openssl ciphers -V`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(description="Such as 0xC0,0x30.")
    name: str = Field(description="OpenSSL's name.")
    key_exchange: str = Field(description="ECDH, DH or RSA; any in TLS 1.3.")
    authentication: str = Field(description="RSA, ECDSA, DSS or None; any in TLS 1.3.")
    encryption: str = Field(description="Such as AESGCM(256), or None.")
    mac: str = Field(description="AEAD, or a hash.")

    @property
    def cipher(self) -> str:
        return self.encryption.partition("(")[0]

    @property
    def weaknesses(self) -> frozenset[Weakness]:
        found = set()
        if self.cipher == "None":
            found.add(Weakness.NO_ENCRYPTION)
        if self.authentication == "None":
            found.add(Weakness.ANONYMOUS)
        if self.cipher in WEAK_CIPHERS:
            found.add(Weakness.CIPHER)
        return frozenset(found)


# RFC 7465 forbids RC4. A 64-bit block repeats after 2^32 blocks (CVE-2016-2183),
# and NIST has not allowed encryption with 3DES since the end of 2023.
WEAK_CIPHERS = frozenset({"RC4", "3DES", "DES", "RC2", "IDEA"})
# Weak ciphers a server may accept and a client may not be able to ask for.
PROBED_CIPHERS = ("RC4", "3DES")
# What no OpenSSL 3.5 offers, or not without a secret agreed before. Servers with old or
# other libraries do take some of these.
NEVER_OFFERED = "static ECDH, PSK, SRP, GOST, export, single DES or Camellia-GCM"

_LINE = re.compile(
    r"^\s*(?P<id>0x[0-9A-F]{2},0x[0-9A-F]{2}) - (?P<name>\S+)\s+\S+\s+"
    r"Kx=(?P<key_exchange>\S+)\s+Au=(?P<authentication>\S+)\s+"
    r"Enc=(?P<encryption>\S+)\s+Mac=(?P<mac>\S+)\s*$",
    re.MULTILINE,
)


def _tls13(suite_id: str, name: str, encryption: str) -> Suite:
    return Suite(
        id=suite_id,
        name=name,
        key_exchange="any",
        authentication="any",
        encryption=encryption,
        mac="AEAD",
    )


# RFC 8446, B.4. OpenSSL lists only the first three unless told otherwise.
TLS13_SUITES = (
    _tls13("0x13,0x02", "TLS_AES_256_GCM_SHA384", "AESGCM(256)"),
    _tls13("0x13,0x03", "TLS_CHACHA20_POLY1305_SHA256", "CHACHA20/POLY1305(256)"),
    _tls13("0x13,0x01", "TLS_AES_128_GCM_SHA256", "AESGCM(128)"),
    _tls13("0x13,0x04", "TLS_AES_128_CCM_SHA256", "AESCCM(128)"),
    _tls13("0x13,0x05", "TLS_AES_128_CCM_8_SHA256", "AESCCM8(128)"),
)


def parse_suites(output: str) -> tuple[Suite, ...]:
    """Parse ``openssl ciphers -V``."""
    return tuple(Suite.model_validate(m.groupdict()) for m in _LINE.finditer(output))
