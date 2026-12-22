import json
from pathlib import Path

import pytest

from pqlatte.audit import AuditLog


def test_appends_one_json_object_per_line(tmp_path: Path) -> None:
    path = tmp_path / "new" / "audit.jsonl"
    for n in (1, 2):
        with AuditLog(path) as log:
            log.write("scan_started", n=n)
            assert json.loads(path.read_text().splitlines()[-1])["n"] == n  # already on disk
    first, second = map(json.loads, path.read_text().splitlines())
    assert (first["event"], first["n"], second["n"]) == ("scan_started", 1, 2)
    assert first["scan"] != second["scan"]
    assert first["time"].endswith("Z")
    assert path.stat().st_mode & 0o777 == 0o600


def test_an_unwritable_log_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(OSError, match="directory"):
        AuditLog(tmp_path)
