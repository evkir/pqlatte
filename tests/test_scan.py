from pqlatte.scan import run_pack, run_scan
from pqlatte.verdict import Verdict
from tests.fixtures.fake_packs import AbsentPack, CrashPack, GoodPack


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


def test_bad_context_becomes_an_error() -> None:
    r = run_pack(GoodPack, "h", None, 0)
    assert r.error is not None
    assert r.error.startswith("ValidationError")


def test_scan_runs_every_pack_on_every_target_in_order() -> None:
    rep = run_scan(["t1", "t2"], {"good": GoodPack, "absent": AbsentPack})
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
