"""Servers that are asked for TLS in their own protocol, in the docker lab."""

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pqlatte.builtin_packs.tls_negotiation import PROFILES, TlsPqNegotiationPack
from pqlatte.cli import EXIT_PACK_ERROR, app
from pqlatte.scan import run_pack
from pqlatte.verdict import Verdict

LAB = Path(__file__).parents[1] / "lab"
pytestmark = [
    pytest.mark.lab,
    pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1"),
]


@pytest.mark.parametrize(
    ("target", "floor", "ceiling"),
    [
        ("postgres://127.0.0.1:14471", Verdict.ABSENT, Verdict.ABSENT),
        ("postgres://127.0.0.1:14472", Verdict.SUPPORTED, Verdict.NEGOTIATED),
        ("imap://127.0.0.1:14474", Verdict.NEGOTIATED, Verdict.NEGOTIATED),
        ("pop3://127.0.0.1:14475", Verdict.NEGOTIATED, Verdict.NEGOTIATED),
    ],
)
def test_range_over_all_clients(target: str, floor: Verdict, ceiling: Verdict) -> None:
    run = run_pack(TlsPqNegotiationPack, target, None, 10)
    assert run.error is None
    assert run.verdict is not None
    assert run.verdict.complete
    assert set(run.verdict.per_peer) == set(PROFILES)
    assert (run.verdict.floor, run.verdict.ceiling) == (floor, ceiling)


def test_a_server_without_tls_is_an_error_not_absent() -> None:
    args = ["scan", "postgres://127.0.0.1:14473", "-p", "tls-pq-negotiation"]
    result = CliRunner().invoke(app, [*args, "-s", str(LAB / "scope.toml")])
    assert result.exit_code == EXIT_PACK_ERROR
    assert "StartTlsUnavailable" in result.output
    assert "absent" not in result.output
