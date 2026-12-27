from pathlib import Path

import pytest

from pqlatte import targets
from pqlatte.packs import Surface
from pqlatte.scan import plan_scan
from pqlatte.scope import Activity, LoadedScope, Scope
from tests.fixtures.fake_packs import ClientPack, GoodPack, KemPack

PACKS = {"client": ClientPack, "good": GoodPack, "kem": KemPack}


def _scope(tmp_path: Path, host: str, port: int = 4433) -> LoadedScope:
    raw = {
        "version": 1,
        "name": "t",
        "target": [{"host": host, "ports": [port], "allow": ["active"]}],
        "connections_per_minute": 60_000,
    }
    return LoadedScope(
        scope=Scope.model_validate(raw), path=tmp_path / "scope.toml", sha256="0" * 64
    )


def test_a_client_target_is_recognised_and_read() -> None:
    assert targets.is_client("client:127.0.0.1:4433")
    assert not targets.is_client("127.0.0.1:4433")
    assert targets.client_bind("client:127.0.0.1:4433", 0) == ("127.0.0.1", 4433)
    assert targets.client_bind("client:127.0.0.1", 4433) == ("127.0.0.1", 4433)
    assert targets.client_bind("client:[::1]:4433", 0) == ("::1", 4433)


def test_client_bind_rejects_what_it_cannot_read() -> None:
    with pytest.raises(ValueError, match="not a client target"):
        targets.client_bind("127.0.0.1:4433", 0)
    with pytest.raises(ValueError, match="needs an address"):
        targets.client_bind("client:", 0)


def test_a_client_target_is_not_a_harness_or_a_starttls_target() -> None:
    assert not targets.is_harness("client:127.0.0.1:4433")
    assert targets.starttls("client:127.0.0.1:4433") is None


def test_each_surface_takes_only_its_own_targets() -> None:
    assert ClientPack.accepts("client:127.0.0.1:4433")
    assert not ClientPack.accepts("127.0.0.1:4433")
    assert not ClientPack.accepts("harness:/bin/true")
    assert not GoodPack.accepts("client:127.0.0.1:4433")
    assert not KemPack.accepts("client:127.0.0.1:4433")
    assert Surface.TLS_CLIENT in ClientPack.info.surfaces


def test_listening_needs_a_scope_like_any_other_network_pack(tmp_path: Path) -> None:
    plan = plan_scan(["client:127.0.0.1:4433"], PACKS, None)
    assert [r.reason for r in plan.refused] == ["network targets need a scope file"]
    assert plan.runs == ()


def test_the_scope_has_to_allow_the_address_we_bind(tmp_path: Path) -> None:
    allowed = plan_scan(["client:127.0.0.1:4433"], PACKS, _scope(tmp_path, "127.0.0.1").scope)
    assert allowed.runs == (("client:127.0.0.1:4433", "client"),)
    assert allowed.refused == ()

    elsewhere = plan_scan(["client:127.0.0.1:4433"], PACKS, _scope(tmp_path, "10.0.0.1").scope)
    assert elsewhere.runs == ()
    assert elsewhere.refused


def test_a_listening_target_is_never_resolved(tmp_path: Path) -> None:
    def never(host: str) -> list[str]:
        raise AssertionError(f"resolved {host}")

    plan = plan_scan(
        ["client:127.0.0.1:4433"], PACKS, _scope(tmp_path, "127.0.0.1").scope, resolver=never
    )
    assert plan.runs == (("client:127.0.0.1:4433", "client"),)
    assert plan.addresses == {}


def test_the_port_cannot_be_left_out_when_the_pack_has_no_default(tmp_path: Path) -> None:
    class NoPort(ClientPack):
        default_port = None

    plan = plan_scan(["client:127.0.0.1"], {"client": NoPort}, _scope(tmp_path, "127.0.0.1").scope)
    assert plan.runs == ()
    assert "no default port" in plan.refused[0].reason


def test_activity_for_a_listening_pack_is_active() -> None:
    assert ClientPack.activity is Activity.ACTIVE
