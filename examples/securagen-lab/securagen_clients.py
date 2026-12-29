"""The two clients of the securagen lab that offer ML-KEM next to a classical group.

The lab asks what these exact offers end up with. They are close to built-in
profiles but not equal, and on some servers the difference decides: Chrome also
offers P-384, P1 does not. A pack with other clients needs no code of its own,
only their offers. The price: the built-in packs are no part of the pack API, so this
one is tested with the PQLatte next to it and may not work with another.
Definitions: profiles/profiles.json in
https://github.com/securagenai/pqc-tls-benchmark-dataset
"""

from typing import ClassVar

from pqlatte.builtin_packs.tls_negotiation import TlsPqNegotiationPack
from pqlatte.packs import PackInfo, Surface
from pqlatte.tls import Offer


class SecuragenClientsPack(TlsPqNegotiationPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="securagen-clients",
        version="0.1.0",
        summary="TLS 1.3: what the browser-like and the retry client of the securagen lab get",
        surfaces=frozenset({Surface.TLS}),
        references=("https://github.com/securagenai/pqc-tls-benchmark-dataset",),
    )
    profiles: ClassVar[dict[str, Offer]] = {
        # Browser-like: a key share for the hybrid and one for X25519.
        "P1": Offer(("X25519MLKEM768", "X25519", "secp256r1"), ("X25519MLKEM768", "X25519")),
        # Prefers the hybrid but sends a key share for X25519 only.
        "P3": Offer(("X25519MLKEM768", "X25519"), ("X25519",)),
    }
    default_profiles: ClassVar[tuple[str, ...]] = tuple(profiles)
