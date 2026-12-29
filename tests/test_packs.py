from importlib.metadata import EntryPoint
from typing import ClassVar

import pytest
from pydantic import ValidationError

from pqlatte.engine import aggregate
from pqlatte.evidence import Finding
from pqlatte.packs import (
    ENTRY_POINT_GROUP,
    AttackPack,
    PackInfo,
    Result,
    RunContext,
    Surface,
    load_packs,
)
from pqlatte.verdict import Verdict

MOD = "tests.fixtures.fake_packs"


def ep(name: str, attr: str, module: str = MOD) -> EntryPoint:
    return EntryPoint(name=name, value=f"{module}:{attr}", group=ENTRY_POINT_GROUP)


def test_loads_valid_pack_and_runs_it() -> None:
    reg = load_packs([ep("good", "GoodPack")])
    assert reg.errors == {}
    pack = reg.packs["good"]()
    ctx = RunContext(target="t:443", peer_profiles=("chrome", "curl"))
    tv = aggregate(r for r in pack.run(ctx) if isinstance(r, Finding))
    assert tv.floor is Verdict.SUPPORTED
    assert set(tv.per_peer) == {"chrome", "curl"}


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        (ep("noinfo", "NoInfoPack"), "info"),
        (ep("notpack", "NotAPack"), "not an AttackPack"),
        (ep("missing", "Nope"), "import failed"),
        (ep("nomod", "X", "tests.fixtures.does_not_exist"), "import failed"),
        (ep("other-name", "GoodPack"), "info.name"),
        (ep("no-run", "NoRunPack"), "does not define run"),
        (ep("needy", "NeedyPack"), "without arguments: missing a required argument: 'engine'"),
    ],
)
def test_bad_packs_are_isolated(entry: EntryPoint, expected: str) -> None:
    reg = load_packs([entry, ep("good", "GoodPack")])
    assert "good" in reg.packs
    assert expected in reg.errors[entry.name]


def test_duplicate_names() -> None:
    reg = load_packs([ep("good", "GoodPack"), ep("good", "GoodPack")])
    assert list(reg.packs) == ["good"]
    assert reg.errors["good"] == "duplicate pack name"


def test_default_discovery_does_not_crash() -> None:
    reg = load_packs()
    assert isinstance(reg.packs, dict)


@pytest.mark.parametrize("name", ["A", "x", "has_underscore", "-lead", "a" * 64])
def test_pack_name_must_be_slug(name: str) -> None:
    with pytest.raises(ValidationError):
        PackInfo(name=name, version="1", summary="s", surfaces=frozenset({Surface.KEM}))


def test_pack_needs_a_surface() -> None:
    with pytest.raises(ValidationError):
        PackInfo(name="ok", version="1", summary="s", surfaces=frozenset())


def test_run_context_validation() -> None:
    with pytest.raises(ValidationError):
        RunContext(target="t", peer_profiles=())
    with pytest.raises(ValidationError):
        RunContext(target="t", peer_profiles=("a",), timeout_s=0)


@pytest.mark.parametrize(
    ("surface", "accepted"),
    [
        (Surface.KEM, "harness:x"),
        (Surface.SIGNATURE, "sig-harness:x"),
        (Surface.TLS, "h:443"),
    ],
)
def test_each_surface_takes_its_own_targets(surface: Surface, accepted: str) -> None:
    class Pack(AttackPack):
        info: ClassVar[PackInfo] = PackInfo(
            name="some-pack", version="1", summary="s", surfaces=frozenset({surface})
        )

        def run(self, ctx: RunContext) -> list[Result]:
            return []

    taken = [t for t in ("harness:x", "sig-harness:x", "h:443") if Pack.accepts(t)]
    assert taken == [accepted]


def test_only_packs_that_can_ask_for_tls_get_starttls_targets() -> None:
    packs = load_packs().packs
    assert {n for n, p in packs.items() if p.accepts("smtp://mail.test")} == {
        "tls-inventory",
        "tls-pq-negotiation",
        "tls-server-library",
        "tls-x509",
    }
    # A pack from elsewhere does not get them until it says that it can.
    good = load_packs([ep("good", "GoodPack")]).packs["good"]
    assert good.accepts("mail.test:465")
    assert not good.accepts("smtp://mail.test")
