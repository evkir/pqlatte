"""pqlatte discover, and scan --found."""

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import cli
from pqlatte.cli import EXIT_PACK_ERROR, EXIT_UNASSESSED, app
from pqlatte.discovery import Discovery, discover
from tests.fixtures.fake_packs import AbsentPack, GoodPack
from tests.test_discovery import HERE, TLS13, FakeEngine, closed_port, quick, server

__all__ = ["quick"]


def test_discover_and_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    path = tmp_path / "scope.toml"
    out = tmp_path / "found.json"

    def packs_for(_: object) -> dict[str, Any]:
        return {"good": GoodPack, "absent": AbsentPack}

    with server(b"SSH-2.0-x\r\n") as ssh, server() as tls:
        engine = FakeEngine({tls: TLS13})

        def fake(*args: Any, **options: Any) -> Discovery:
            return discover(*args, **options, engine_factory=lambda: engine)

        monkeypatch.setattr(cli, "discover", fake)
        path.write_text(
            'version = 1\nname = "t"\nconnections_per_minute = 60000\n'
            f'[[target]]\nhost = "{HERE}"\nports = [{ssh}, {tls}]\n'
        )
        args = ["discover", "-s", str(path)]
        result = runner.invoke(app, [*args, "--names", "-"], input="evil.test\n")
        assert result.exit_code == 0, result.output
        assert set(result.stdout.splitlines()) == {
            f"{HERE}:{ssh}\tssh\tSSH-2.0-x\tscope",
            f"{HERE}:{tls}\ttls\tTLSv1.3\tscope",
            "evil.test\tnot covered by the scope",
        }
        assert runner.invoke(app, [*args, "-f", "json", "-o", str(out)]).exit_code == 0

    monkeypatch.setattr(cli, "_select", packs_for)
    scanned = runner.invoke(app, ["scan", "--found", str(out), "-s", str(path)])
    rows = [line.split("\t")[:2] for line in scanned.stdout.splitlines()]
    # Both packs are for TLS, so the SSH server gets neither.
    assert [r for r in rows if r[1] in {"good", "absent"}] == [
        [f"{HERE}:{tls}", "absent"],
        [f"{HERE}:{tls}", "good"],
    ]


def test_nothing_found_and_bad_arguments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    path = tmp_path / "scope.toml"
    monkeypatch.delenv("PQLATTE_SCOPE", raising=False)
    monkeypatch.setattr(
        cli, "discover", lambda *a, **o: discover(*a, **o, engine_factory=lambda: FakeEngine({}))
    )
    head = 'version = 1\nname = "t"\n'
    path.write_text(f'{head}[[target]]\nhost = "{HERE}"\nports = [{closed_port()}]\n')
    out = tmp_path / "found.json"
    args = ["discover", "-s", str(path), "-f", "json", "-o", str(out)]
    assert runner.invoke(app, args).exit_code == EXIT_UNASSESSED
    for bad in (
        ["scan", "--found", str(out), "-s", str(path)],
        ["scan", "--found", str(path), "-s", str(path)],
        ["scan", "-s", str(path)],
        ["discover"],
        ["discover", "-s", str(out)],
        ["discover", "-s", str(path), "--names", str(tmp_path / "none")],
    ):
        assert runner.invoke(app, bad).exit_code == EXIT_PACK_ERROR, bad
    path.write_text(f'{head}expires = 2020-01-01\n[[target]]\nhost = "{HERE}"\nports = [1]\n')
    assert runner.invoke(app, args).exit_code == EXIT_PACK_ERROR
