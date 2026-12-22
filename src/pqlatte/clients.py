"""Default TLS 1.3 key-exchange offers of real clients.

Each profile reproduces the client's supported_groups order and its key shares.
It is not a full fingerprint: cipher suites, GREASE, extension order and the
rest of the ClientHello stay those of the engine, so a server that treats
clients differently by JA3/JA4 can still answer the real product differently.

``basis`` says how the offer was established. "capture": a ClientHello of that
client was recorded and is replayed in the tests. "source": read from the
release source only.
"""

from dataclasses import dataclass
from typing import Literal

from pqlatte.tls import Offer

_X25519_PAIR = ("X25519MLKEM768", "X25519")


@dataclass(frozen=True)
class ClientProfile:
    versions: str
    offer: Offer
    basis: Literal["capture", "source"]
    source: str


CLIENTS: dict[str, ClientProfile] = {
    "chrome-158": ClientProfile(
        versions="Chrome 158 to 160, no field trial (kTLSKeyExchangeECCPreferP384 off)",
        offer=Offer(("X25519MLKEM768", "X25519", "secp256r1", "secp384r1"), _X25519_PAIR),
        basis="capture",
        source="chromium 158.0.8127.88 net/ssl/ssl_config_service.cc",
    ),
    "firefox-162": ClientProfile(
        versions="Firefox 162",
        offer=Offer(
            ("X25519MLKEM768", "X25519", "secp256r1", "secp384r1", "secp521r1"),
            ("X25519MLKEM768", "X25519", "secp256r1"),
        ),
        basis="source",
        source="firefox 162.0.3 security/manager/ssl/nsNSSIOLayer.cpp",
    ),
    "go-1.24": ClientProfile(
        versions="Go 1.24, 1.25",
        offer=Offer(
            ("X25519MLKEM768", "X25519", "secp256r1", "secp384r1", "secp521r1"), _X25519_PAIR
        ),
        basis="capture",
        source="go1.25.14 crypto/tls/defaults.go",
    ),
    "go-1.26": ClientProfile(
        versions="Go 1.26.0 to 1.26.11, 1.27.0 to 1.27.4",
        offer=Offer(
            (
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024",
                "X25519",
                "secp256r1",
                "secp384r1",
                "secp521r1",
            ),
            _X25519_PAIR,
        ),
        basis="capture",
        source="go1.26.11 crypto/tls/defaults.go",
    ),
    "go-1.26.12": ClientProfile(
        versions="Go 1.26.12+, 1.27.5+ (tlsdemote256ecc)",
        offer=Offer(
            (
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024",
                "secp384r1",
                "secp521r1",
                "X25519",
                "secp256r1",
            ),
            ("X25519MLKEM768", "secp384r1"),
        ),
        basis="capture",
        source="go1.27.5 crypto/tls/defaults.go, https://go.dev/blog/go-256ecc-pqc",
    ),
    "openssl-3.5": ClientProfile(
        versions="OpenSSL 3.5, 3.6",
        offer=Offer(
            (
                "X25519MLKEM768",
                "X25519",
                "secp256r1",
                "X448",
                "secp384r1",
                "secp521r1",
                "ffdhe2048",
                "ffdhe3072",
            ),
            _X25519_PAIR,
        ),
        basis="capture",
        source="openssl-3.5.10 ssl/t1_lib.c TLS_DEFAULT_GROUP_LIST",
    ),
    "java-25.0.5": ClientProfile(
        versions="OpenJDK 25.0.5+ (JDK 27 drops ffdhe6144 and ffdhe8192)",
        offer=Offer(
            (
                "X25519MLKEM768",
                "X25519",
                "secp256r1",
                "secp384r1",
                "secp521r1",
                "X448",
                "ffdhe2048",
                "ffdhe3072",
                "ffdhe4096",
                "ffdhe6144",
                "ffdhe8192",
            ),
            _X25519_PAIR,
        ),
        basis="source",
        source="jdk-25.0.5-ga sun/security/ssl/NamedGroup.java, KeyShareExtension.java",
    ),
}
