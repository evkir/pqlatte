import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from pqlatte.evidence import Finding
from pqlatte.packs import RunContext
from pqlatte.scan import plan_scan, run_pack, run_scan
from pqlatte.scope import Activity, LoadedScope, Scope, ScopeError
from pqlatte.verdict import Verdict
from tests.fixtures.fake_packs import AbsentPack, CrashPack, GoodPack, KemPack, StrayPack


def loaded(tmp_path: Path, *hosts: str) -> LoadedScope:
    targets = [{"host": h, "ports": [443]} for h in hosts]
    raw = {"version": 1, "name": "t", "target": targets, "connections_per_minute": 60_000}
    return LoadedScope(
        scope=Scope.model_validate(raw), path=tmp_path / "scope.toml", sha256="0" * 64
    )


def test_default_profiles_come_from_the_pack() -> None:
    r = run_pack(AbsentPack, "h", None, 1.0)
    assert r.verdict is not None
    assert set(r.verdict.per_peer) == {"a", "b"}


def test_explicit_peers_override_defaults() -> None:
    r = run_pack(AbsentPack, "h", ["x"], 1.0)
    assert r.verdict is not None
    assert set(r.verdict.per_peer) == {"x"}


def test_crash_becomes_an_error_not_an_exception() -> None:
    r = run_pack(CrashPack, "h", None, 1.0)
    assert r.error == "RuntimeError: engine exploded"
    assert (r.pack, r.pack_version) == ("crash", "0.1.0")


@pytest.mark.parametrize("stray", ["dict", "str", "NoneType"])
def test_a_result_of_a_wrong_type_is_an_error_not_dropped(stray: str) -> None:
    # The pack yields a good check first, so without the error the run would look clean.
    run = run_pack(StrayPack, "h", [stray], 1)
    assert run.checks == ()
    assert run.error is not None
    assert f"the pack yielded a {stray}, not a Finding" in run.error


def test_bad_context_becomes_an_error() -> None:
    r = run_pack(GoodPack, "h", None, 0)
    assert r.error is not None
    assert r.error.startswith("ValidationError")


def test_scan_runs_every_pack_on_every_target_in_order(tmp_path: Path) -> None:
    scope = loaded(tmp_path, "t1", "t2")
    rep = run_scan(["t1", "t2"], {"good": GoodPack, "absent": AbsentPack}, scope=scope)
    assert rep.scope is not None
    assert rep.scope.name == "t"
    assert [(r.target, r.pack) for r in rep.runs] == [
        ("t1", "absent"),
        ("t1", "good"),
        ("t2", "absent"),
        ("t2", "good"),
    ]
    assert rep.started_at <= rep.finished_at
    assert not rep.errors
    good = rep.runs[1].verdict
    assert good is not None
    assert good.floor is Verdict.SUPPORTED


def test_the_library_api_enforces_the_scope_too(tmp_path: Path) -> None:
    ran = []

    class Spy(GoodPack):
        def __init__(self) -> None:
            ran.append(1)

    with pytest.raises(ScopeError, match="t1: network targets need a scope file"):
        run_scan(["t1"], {"good": Spy})
    with pytest.raises(ScopeError, match="t2 is not listed"):
        run_scan(["t1", "t2"], {"good": Spy}, scope=loaded(tmp_path, "t1"))
    assert ran == []


def test_a_scan_connects_to_the_addresses_that_were_checked(tmp_path: Path) -> None:
    """DNS that answers differently the second time must not lead to an excluded address."""
    answers = iter([["192.0.2.1"], ["10.0.0.5"]])
    raw = {
        "version": 1,
        "name": "t",
        "target": [{"host": "a.test", "ports": [443]}],
        "exclude": ["10.0.0.5"],
    }
    scope = LoadedScope(
        scope=Scope.model_validate(raw), path=tmp_path / "scope.toml", sha256="0" * 64
    )
    seen = []

    class Engine:
        name = "fake"
        addresses: tuple[str, ...] = ()
        starttls: str | None = None

    class Spy(GoodPack):
        def run(self, ctx: RunContext) -> Iterator[Finding]:
            seen.append(ctx.engine(Engine).addresses)
            yield from super().run(ctx)

    packs = {"good": Spy, "absent": AbsentPack}
    run_scan(["A.test"], packs, scope=scope, resolver=lambda _: next(answers))
    assert seen == [("192.0.2.1",)]
    log = [json.loads(x) for x in scope.audit_path.read_text().splitlines()]
    started = [x["addresses"] for x in log if x["event"] == "run_started"]
    assert started == [["192.0.2.1"]] * 2


def test_library_targets_run_without_a_scope() -> None:
    rep = run_scan(["harness:x"], {"kem": KemPack, "good": GoodPack})
    assert (rep.scope, [r.pack for r in rep.runs]) == (None, ["kem"])


def test_a_malformed_target_is_refused_not_run(tmp_path: Path) -> None:
    plan = plan_scan(["-oX"], {"good": GoodPack}, loaded(tmp_path, "h").scope)
    assert plan.runs == ()
    assert plan.refused[0].reason == "bad target: '-oX'"


def test_report_says_how_to_run_it_again() -> None:
    rep = run_scan(["harness:x"], {"kem": KemPack}, ["ok"], 3.0)
    r = rep.reproduction
    assert r is not None
    assert (r.targets, r.packs, r.peers, r.timeout_s) == (("harness:x",), ("kem",), ("ok",), 3.0)
    assert r.python
    assert r.platform
    rep = run_scan(["harness:x"], {"kem": KemPack}, explicit=False)
    assert rep.reproduction is not None
    assert (rep.reproduction.packs, rep.reproduction.peers) == ((), ())


def test_only_names_the_packs_each_target_gets(tmp_path: Path) -> None:
    scope = loaded(tmp_path, "t1", "t2")
    packs = {"good": GoodPack, "absent": AbsentPack}
    only = {"t1": {"good"}, "t2": {"absent"}}
    rep = run_scan(["t1", "t2"], packs, scope=scope, only=only)
    assert [(r.target, r.pack) for r in rep.runs] == [("t1", "good"), ("t2", "absent")]
    assert rep.reproduction is None  # one command would run both packs on both targets


def test_only_does_not_widen_the_scope(tmp_path: Path) -> None:
    scope = loaded(tmp_path, "t1")
    with pytest.raises(ScopeError, match="t2 is not listed"):
        run_scan(["t1", "t2"], {"good": GoodPack}, scope=scope, only={"t1": [], "t2": ["good"]})
    assert "run_started" not in (tmp_path / "pqlatte-audit.jsonl").read_text()


def test_mysql_has_to_be_allowed_as_active(tmp_path: Path) -> None:
    """MariaDB shuts out an address after too many handshakes without a login."""

    class Asks(GoodPack):
        starttls = True

    def scope(*allow: str) -> LoadedScope:
        entry = {"host": "h.test", "ports": "any", "allow": list(allow)}
        raw = {"version": 1, "name": "t", "target": [entry], "connections_per_minute": 60_000}
        return LoadedScope(
            scope=Scope.model_validate(raw), path=tmp_path / "scope.toml", sha256="0" * 64
        )

    assert Asks.activity is Activity.DISCOVERY
    assert not run_scan(["smtp://h.test"], {"a": Asks}, scope=scope("discovery")).errors
    with pytest.raises(ScopeError, match="active"):
        run_scan(["mysql://h.test"], {"a": Asks}, scope=scope("discovery"))
    allowed = scope("discovery", "active")
    run_scan(["mysql://h.test"], {"a": Asks}, scope=allowed)
    log = [json.loads(line) for line in allowed.audit_path.read_text().splitlines()]
    assert [e["activity"] for e in log if e["event"] == "run_started"] == ["discovery", "active"]
