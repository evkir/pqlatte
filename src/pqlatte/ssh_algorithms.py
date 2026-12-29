"""What is wrong with the algorithms an SSH server lists.

Each function returns the reason a name is weak, "" if it is sound, or None if
it is not known. An unknown name is reported as such, never as sound.
"""

from pqlatte import classical

# RFC 9142, section 4: SHOULD NOT or MUST NOT.
_WEAK_KEX = (
    ("diffie-hellman-group1-sha1", "1024-bit group"),
    ("diffie-hellman-group-exchange-sha1", "SHA-1"),
    ("rsa1024-sha1", "1024-bit RSA"),
    ("gss-gex-sha1-", "SHA-1"),
    ("gss-group1-sha1-", "1024-bit group"),
    ("gss-group14-sha1-", "SHA-1"),
)
_CIPHERS = (
    ("arcfour", "RC4"),
    ("none", "no encryption"),
    *((c, "64-bit block") for c in ("3des-", "des-", "blowfish-", "cast128-", "idea-")),
    *((c, "") for c in ("aes", "AEAD_AES", "rijndael-", "chacha20-", "camellia", "serpent")),
    *((c, "") for c in ("twofish", "seed-")),
)
_MACS = (
    ("hmac-md5", "MD5"),
    ("none", "no integrity"),
    *((m, "") for m in ("hmac-sha1", "hmac-sha2-", "hmac-sha256", "hmac-ripemd160", "umac-")),
    # SHA-2 with the names of SSH Communications Security, as AsyncSSH also lists them.
    *((f"hmac-sha{n}@ssh.com", "") for n in (224, 384, 512)),
    ("AEAD_AES", ""),
)
_HOST_KEYS = (
    ("ssh-dss", "1024-bit DSA"),
    ("rsa-sha2-", ""),
    *((f"ssh-rsa-sha{n}@ssh.com", "") for n in (224, 256, 384, 512)),
    ("ecdsa-sha2-", ""),
    ("ssh-ed25519", ""),
    ("ssh-ed448", ""),
    ("ssh-mldsa", ""),
)
MIN_RSA_BITS = 2048  # 112 bits of security, SP 800-131A


def _lookup(name: str, table: tuple[tuple[str, str], ...]) -> str | None:
    return next((why for prefix, why in table if name.startswith(prefix)), None)


def kex_weakness(name: str) -> str | None:
    if why := _lookup(name, _WEAK_KEX):
        return why
    known = classical.is_pq(name) or classical.family(name) is not None
    return "" if known else None


def cipher_weakness(name: str) -> str | None:
    return _lookup(name, _CIPHERS)


def mac_weakness(name: str) -> str | None:
    return _lookup(name, _MACS)


def host_key_weakness(name: str) -> str | None:
    """Of the signature algorithm; the size of an RSA key is a separate question."""
    if name in {"ssh-rsa", "ssh-rsa-cert-v01@openssh.com"}:
        return "signs with SHA-1"
    return _lookup(name, _HOST_KEYS)
