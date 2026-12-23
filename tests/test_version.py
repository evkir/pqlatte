import re
from importlib.metadata import version
from pathlib import Path

import pqlatte


def test_version_is_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:[.-]?(?:a|b|rc|dev)\d+)?", pqlatte.__version__)


def test_installed_metadata_matches_package() -> None:
    assert version("pqlatte") == pqlatte.__version__


def test_the_newest_changelog_entry_is_this_version() -> None:
    text = (Path(__file__).parents[1] / "CHANGELOG.md").read_text()
    newest = re.search(r"^## (\S+) - \d{4}-\d{2}-\d{2}$", text, re.MULTILINE)
    assert newest is not None
    assert newest[1] == pqlatte.__version__
