import re
from importlib.metadata import version

import pqlatte


def test_version_is_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:[.-]?(?:a|b|rc|dev)\d+)?", pqlatte.__version__)


def test_installed_metadata_matches_package() -> None:
    assert version("pqlatte") == pqlatte.__version__
