"""Reads supported_groups and key_share out of a raw ClientHello message."""

import struct

from pqlatte.tls import Offer

NAMES = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}
SUPPORTED_GROUPS = 10
KEY_SHARE = 51


def _names(groups: list[int]) -> tuple[str, ...]:
    # RFC 8701 GREASE values are 0x?A?A with equal bytes; clients add them at random.
    return tuple(NAMES[g] for g in groups if not (g & 0x0F0F == 0x0A0A and g >> 8 == g & 0xFF))


def _u16(data: bytes, pos: int) -> int:
    return int(struct.unpack_from(">H", data, pos)[0])


def parse_offer(msg: bytes) -> Offer:
    pos = 4 + 2 + 32  # handshake header, legacy_version, random
    pos += 1 + msg[pos]  # session id
    pos += 2 + _u16(msg, pos)  # cipher suites
    pos += 1 + msg[pos]  # compression methods
    end = pos + 2 + _u16(msg, pos)
    pos += 2
    groups: list[int] = []
    shares: list[int] = []
    while pos < end:
        kind, size = _u16(msg, pos), _u16(msg, pos + 2)
        body = msg[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if kind == SUPPORTED_GROUPS:
            groups = [_u16(body, i) for i in range(2, size, 2)]
        elif kind == KEY_SHARE:
            i = 2
            while i < size:
                shares.append(_u16(body, i))
                i += 4 + _u16(body, i + 2)
    return Offer(_names(groups), _names(shares))
