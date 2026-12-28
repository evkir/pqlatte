"""Where a target depends on classical public-key cryptography.

RSA, elliptic curves and finite-field Diffie-Hellman all fall to Shor's
algorithm, so this list is what a migration has to replace. It is read from the
evidence packs already collected; nothing here connects to a target. PQ hybrids
are left out: their classical half is not what they rest on.
"""

from collections.abc import Iterable, Iterator
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from pqlatte.evidence import Evidence
from pqlatte.pki import Certificate
from pqlatte.tls import canonical


class Family(StrEnum):
    RSA = "RSA"
    ECC = "ECC"
    FFDH = "FFDH"
    DSA = "DSA"


class Role(StrEnum):
    KEY_EXCHANGE = "key exchange"
    CERTIFICATE_KEY = "certificate key"
    ISSUER_KEY = "issuer key"
    HOST_KEY = "host key"


class ClassicalUse(BaseModel):
    """One dependency of one target, once however many packs saw it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str
    family: Family
    role: Role = Field(description="What the target uses it for.")
    algorithm: str = Field(description="Name of the group, key exchange or key.")


_PQ = ("mlkem", "kyber", "sntrup", "mldsa", "ml-dsa", "slh-dsa", "frodo", "bike", "hqc")
# Prefixes of TLS group, SSH key exchange and key names, lower case.
_PREFIXES = (
    (Family.RSA, ("rsa", "ssh-rsa")),
    (Family.DSA, ("dsa", "dss", "ssh-dss")),
    (Family.FFDH, ("ffdhe", "diffie-hellman-", "gss-g", "gss-gex")),
    (
        Family.ECC,
        (
            "x25519", "x448", "curve25519", "curve448", "sec", "prime256v1", "brainpool",
            "ecdh", "ecdsa", "ec ", "ed25519", "ed448", "ssh-ed25519", "ssh-ed448",
            "gss-curve", "gss-nistp",
        ),
    ),
)  # fmt: skip


def family(name: str) -> Family | None:
    """The family of a group, key exchange or key; None if post-quantum or unknown."""
    low = name.lower()
    if is_pq(low):
        return None
    return next((f for f, prefixes in _PREFIXES if low.startswith(prefixes)), None)


def is_pq(name: str) -> bool:
    return any(p in name.lower() for p in _PQ)


# Key exchange of a TLS suite up to 1.2, in OpenSSL's words.
_SUITE_KEY_EXCHANGE = {
    "RSA": (Family.RSA, "RSA key transport"),
    "ECDH": (Family.ECC, "ECDHE"),
    "DH": (Family.FFDH, "DHE"),
}


def _dicts(value: JsonValue | None) -> list[dict[str, JsonValue]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _names(value: JsonValue | None) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _seen(ev: Evidence) -> Iterator[tuple[Family | None, Role, str]]:
    data = ev.data
    if data.get("ok"):
        for name in (data.get("group"), data.get("kex")):
            if isinstance(name, str):
                yield family(name), Role.KEY_EXCHANGE, canonical(name)
    for name in (*_names(data.get("listed_kex")), *_names(data.get("groups"))):
        yield family(name), Role.KEY_EXCHANGE, name
    for suite in _dicts(data.get("suites")):
        found = _SUITE_KEY_EXCHANGE.get(str(suite.get("key_exchange")))
        if found:
            yield found[0], Role.KEY_EXCHANGE, f"{found[1]} in {data['version']}"
    for key in _dicts(data.get("host_keys")):
        name = str(key["name"])
        yield family(name), Role.HOST_KEY, name


def _chain(ev: Evidence) -> Iterator[tuple[Family | None, Role, str]]:
    for i, raw in enumerate(_dicts(ev.data.get("chain"))):
        key = Certificate.model_validate(raw).key_name
        yield family(key), Role.ISSUER_KEY if i else Role.CERTIFICATE_KEY, key


def uses(target: str, evidence: Iterable[Evidence]) -> list[ClassicalUse]:
    found = {
        ClassicalUse(target=target, family=f, role=role, algorithm=name)
        for ev in evidence
        for f, role, name in (*_seen(ev), *_chain(ev))
        if f is not None
    }
    return sorted(found, key=lambda u: (u.family, u.role, u.algorithm))
