"""Audit log: one JSON object per line, appended before the thing it records.

It says what was authorized and what was run, not what was found; that is the
report's job. It is not tamper-proof: whoever can write the file can edit it.
"""

import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self


class AuditLog:
    """Opening fails if the file cannot be written, so no scan goes unrecorded."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.scan_id = uuid.uuid4().hex
        path.parent.mkdir(parents=True, exist_ok=True)
        # 0600: target lists are confidential in most engagements.
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._file = os.fdopen(fd, "a", encoding="utf-8")

    def write(self, event: str, **fields: object) -> None:
        time = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        record = {"time": time, "scan": self.scan_id, "event": event, **fields}
        self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._file.flush()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._file.close()
