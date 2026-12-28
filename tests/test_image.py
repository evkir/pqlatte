"""The container image holds the lab's engines and what the package asks for.

These read the files only. tests/test_lab_image.py runs the image itself.
"""

import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from pqlatte import __version__

ROOT = Path(__file__).parents[1]
DOCKERFILE = (ROOT / "docker" / "Dockerfile").read_text()
REQUIREMENTS = (ROOT / "docker" / "requirements.txt").read_text()
RELEASE = (ROOT / ".github" / "workflows" / "release.yml").read_text()


def pins(dockerfile: str) -> dict[str, str]:
    return dict(re.findall(r"^ARG (\w+_(?:VERSION|SHA256))=(\S+)$", dockerfile, re.M))


def test_tlsfuzzer_is_the_one_the_lab_checks() -> None:
    commit = re.compile(r"^ARG TLSFUZZER_COMMIT=[0-9a-f]{40}$", re.M)
    lab = commit.search((ROOT / "lab" / "tlsfuzzer" / "Dockerfile").read_text())
    image = commit.search(DOCKERFILE)
    assert lab
    assert image
    assert image[0] == lab[0]


@pytest.mark.parametrize("engine", ["tls-openssl", "ssh-openssh"])
def test_engines_are_the_ones_the_lab_checks(engine: str) -> None:
    lab = pins((ROOT / "lab" / engine / "Dockerfile").read_text())
    assert len(lab) == 2
    assert lab.items() <= pins(DOCKERFILE).items()


def test_openssl_is_configured_as_in_the_lab() -> None:
    # Without these options tls-inventory cannot ask about SSL 3.0, RC4 and 3DES.
    configure = re.compile(r"\./Configure --prefix=/opt/openssl .*?&&", re.S)
    lab = configure.search((ROOT / "lab" / "tls-openssl" / "Dockerfile").read_text())
    image = configure.search(DOCKERFILE)
    assert lab
    assert image
    assert image[0] == lab[0]


def test_base_images_are_pinned_by_digest() -> None:
    bases = re.findall(r"^FROM (\S+)", DOCKERFILE, re.M)
    assert bases
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", base) for base in bases)


def test_requirements_cover_the_package() -> None:
    pinned = dict(re.findall(r"^([\w.-]+)==([^\s;]+)", REQUIREMENTS, re.M))
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    for line in project["dependencies"]:
        wanted = Requirement(line)
        assert wanted.specifier.contains(pinned[wanted.name]), line


def test_every_requirement_has_a_hash() -> None:
    entries = re.split(r"^(?=[\w.-]+==)", REQUIREMENTS, flags=re.M)[1:]
    assert entries
    assert all("--hash=sha256:" in entry for entry in entries)


def test_the_release_publishes_only_what_it_has_run() -> None:
    job = RELEASE[RELEASE.index("\n  image-build:") : RELEASE.index("\n  image:")]
    steps = [job.index(x) for x in ("docker build", "docker/smoke.sh", "docker push")]
    assert steps == sorted(steps)
    assert "needs: publish" in job


@pytest.mark.parametrize("known", [True, False])
def test_entrypoint_passes_arguments_on(tmp_path: Path, known: bool) -> None:
    """With a user that has a name nothing is written, and arguments stay whole."""
    fake = tmp_path / "pqlatte"
    fake.write_text('#!/bin/sh\nfor a in "$@"; do echo "<$a>"; done\nexit 4\n')
    fake.chmod(0o755)
    name = tmp_path / "id"
    name.write_text(f'#!/bin/sh\n[ "$1" = -un ] && exit {0 if known else 1}\necho 4242\n')
    name.chmod(0o755)
    script = (ROOT / "docker" / "entrypoint.sh").read_text()
    passwd = tmp_path / "passwd"
    passwd.write_text("root:x:0:0::/root:/bin/sh\n")
    copy = tmp_path / "entrypoint.sh"
    copy.write_text(script.replace("/etc/passwd", str(passwd)))
    ran = subprocess.run(
        ["/bin/sh", str(copy), "scan", "sig-harness:python x.py sig", ""],
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert ran.returncode == 4
    assert ran.stdout.splitlines() == ["<scan>", "<sig-harness:python x.py sig>", "<>"]
    added = passwd.read_text().splitlines()[1:]
    assert added == ([] if known else ["pqlatte:x:4242:4242::/work:/usr/sbin/nologin"])


def test_documentation_names_this_version() -> None:
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    tags = {
        t for p in pages for t in re.findall(r"ghcr\.io/evkir/pqlatte:([\w.-]+)", p.read_text())
    }
    assert tags == {__version__}
