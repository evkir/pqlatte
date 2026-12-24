"""The liboqs lab image holds a few files of the package: they must be enough to run."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
ADAPTERS = ROOT / "src" / "pqlatte" / "adapters"


def test_the_copied_files_run_without_the_package(tmp_path: Path) -> None:
    dockerfile = (ROOT / "lab" / "liboqs" / "Dockerfile").read_text()
    copy = re.search(r"^COPY --from=adapters (.+) /opt/pqlatte/(\S+)$", dockerfile, re.M)
    assert copy is not None
    target = tmp_path / copy[2]
    target.mkdir(parents=True)
    for name in copy[1].split():
        shutil.copy(ADAPTERS / name, target)

    # -S hides the installed package, as in the image. Without a library the
    # adapter stops with its own message, which it prints only once imported.
    done = subprocess.run(
        [sys.executable, "-S", "-m", "pqlatte.adapters.liboqs", "kem", "/nonexistent.so"],
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode != 0
    assert "Traceback" not in done.stderr
    assert "/nonexistent.so" in done.stderr
