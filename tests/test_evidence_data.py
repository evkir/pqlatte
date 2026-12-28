"""The declared shapes of evidence data."""

from pqlatte.builtin_packs.ssh_inventory import SshInventoryPack
from pqlatte.builtin_packs.tls_negotiation import TlsPqNegotiationPack
from pqlatte.evidence_data import SHAPES, ClientHandshake, NoAnswer, shape_of
from pqlatte.packs import load_packs

HANDSHAKE = {"offered": ["X25519"], "group": "X25519", "hrr": False, "ok": True}


def test_every_builtin_pack_declares_its_data() -> None:
    builtin = {c for c in load_packs().packs.values() if c.__module__.startswith("pqlatte.")}
    assert builtin == set(SHAPES)


def test_only_marked_keys_may_be_left_out() -> None:
    pack = TlsPqNegotiationPack
    assert shape_of(pack, HANDSHAKE) is ClientHandshake
    assert shape_of(pack, HANDSHAKE | {"alert": "handshake_failure"}) is ClientHandshake
    assert shape_of(pack, {k: v for k, v in HANDSHAKE.items() if k != "hrr"}) is None
    assert shape_of(pack, HANDSHAKE | {"new": 1}) is None


def test_the_shapes_belong_to_one_pack() -> None:
    nothing = {"profile": "kex", "ok": False}
    assert shape_of(SshInventoryPack, nothing) is NoAnswer
    assert shape_of(TlsPqNegotiationPack, nothing) is None
