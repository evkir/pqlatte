"""The documentation is checked like code.

- Relative links, their anchors and the repository paths in the text exist.
- Every ``pqlatte`` command in a bash block is accepted by the real command line,
  and the packs and profiles it names exist.
- Every console block says how it was checked, in a comment before it:

      <!-- run: exit 0 -->            run here, output and exit code compared
      <!-- run: lab, exit 4 -->       the same, with the lab up and PQLATTE_LAB=1
      <!-- not run: reason -->

  In the expected output ``...`` stands for anything, and runs of white space
  are equal to each other.
"""

import doctest
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from pqlatte.cli import app
from pqlatte.packs import load_packs

ROOT = Path(__file__).parents[1]
PAGES = [
    ROOT / "README.md",
    ROOT / "examples" / "README.md",
    ROOT / "lab" / "README.md",
    *sorted((ROOT / "docs").rglob("*.md")),
]
# PyPI shows README.md too, where relative links lead nowhere.
BLOB = "https://github.com/evkir/pqlatte/blob/main/"
IMAGE = "ghcr.io/evkir/pqlatte:"
EXAMPLE_PACKS = {"example-own-clients", "securagen-clients"}

_FENCE = re.compile(
    r"(?:^<!-- (?P<note>[^\n]*) -->\n)?^```(?P<lang>\w*)\n(?P<body>.*?)^```$", re.M | re.S
)
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_PATH = re.compile(r"`((?:src|lab|tests|tools|examples|docs)/[\w./-]*)`")
_RUN = re.compile(r"run: (?P<lab>lab, )?exit (?P<code>\d)")


def name(page: Path) -> str:
    return str(page.relative_to(ROOT))


@dataclass(frozen=True)
class Block:
    page: Path
    note: str
    lang: str
    body: str

    def __str__(self) -> str:
        first = self.body.partition("\n")[0]
        return f"{name(self.page)}: {first[:60]}"


BLOCKS = [
    Block(page, m["note"] or "", m["lang"], m["body"])
    for page in PAGES
    for m in _FENCE.finditer(page.read_text())
]
CONSOLE = [b for b in BLOCKS if b.lang == "console"]


def anchors(page: Path) -> set[str]:
    """GitHub's anchors for the headings of a page."""
    text = _FENCE.sub("", page.read_text())
    titles = re.findall(r"^#+ (.+)$", text, re.M)
    return {re.sub(r"[^\w\- ]", "", t.lower()).replace(" ", "-") for t in titles}


@pytest.mark.parametrize("page", PAGES, ids=name)
def test_links_and_paths_exist(page: Path) -> None:
    text = _FENCE.sub("", page.read_text())
    broken = [p for p in _PATH.findall(text) if not (ROOT / p).exists()]
    for link in _LINK.findall(text):
        base = ROOT if link.startswith(BLOB) else page.parent
        path, _, anchor = link.removeprefix(BLOB).partition("#")
        if "://" in path:
            continue
        target = (base / path).resolve() if path else page
        if not target.exists() or (anchor and anchor not in anchors(target)):
            broken.append(link)
    assert not broken


def test_readme_has_no_relative_links() -> None:
    links = _LINK.findall(_FENCE.sub("", (ROOT / "README.md").read_text()))
    assert [x for x in links if "://" not in x] == []


def test_every_page_is_in_the_index() -> None:
    index = ROOT / "docs" / "README.md"
    linked = {(index.parent / x).resolve() for x in _LINK.findall(index.read_text())}
    assert {p for p in PAGES if p.is_relative_to(index.parent)} - {index} <= linked


def test_every_builtin_pack_is_described() -> None:
    builtin = {n for n, c in load_packs().packs.items() if c.__module__.startswith("pqlatte.")}
    assert builtin <= anchors(ROOT / "docs" / "methodology" / "packs.md")


def commands(block: Block) -> Iterator[list[str]]:
    """The pqlatte commands of a block, without the shell around them."""
    text = block.body.replace("\\\n", " ")
    if block.lang == "console":
        text = "\n".join(x[2:] for x in text.splitlines() if x.startswith("$ "))
    for line in text.splitlines():
        words = shlex.split(line, comments=True)
        if words[:1] == ["pqlatte"]:
            yield words[1:]
        elif words[:2] == ["docker", "run"]:
            image = next(i for i, w in enumerate(words) if w.startswith(IMAGE))
            yield words[image + 1 :]


COMMANDS = [(b, c) for b in BLOCKS if b.lang in {"bash", "console"} for c in commands(b)]


@pytest.mark.parametrize(("block", "args"), COMMANDS, ids=[shlex.join(c) for _, c in COMMANDS])
def test_commands_are_accepted_by_the_command_line(block: Block, args: list[str]) -> None:
    command = typer.main.get_command(app)
    if args == ["--version"]:
        return
    rest = list(args)
    while hasattr(command, "commands"):
        command = command.commands[rest.pop(0)]
    # Parses the arguments, raises a usage error if one is wrong, runs nothing.
    context = command.make_context(command.name, rest)
    installed = load_packs().packs
    named = [x for x in context.params.get("pack") or [] if x not in EXAMPLE_PACKS]
    assert set(named) <= installed.keys()
    if peers := context.params.get("peer"):
        profiles = {p for n in named for p in installed[n].default_profiles}
        assert set(peers) <= profiles


def test_commands_stand_in_blocks_that_are_checked() -> None:
    # A block without a language is not parsed above, so a wrong option would go unseen.
    unchecked = [str(b) for b in BLOCKS if not b.lang and re.search(r"^pqlatte ", b.body, re.M)]
    assert not unchecked


def test_console_blocks_say_how_they_were_checked() -> None:
    unmarked = [str(b) for b in CONSOLE if not re.match(r"run: |not run: .", b.note)]
    assert not unmarked


def runnable(lab: bool) -> list[Block]:
    return [b for b in CONSOLE if (m := _RUN.fullmatch(b.note)) and bool(m["lab"]) is lab]


def check(block: Block) -> None:
    first, _, want = block.body.partition("\n")
    assert first.startswith("$ ")
    env = {k: v for k, v in os.environ.items() if k != "PQLATTE_SCOPE"}
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env['PATH']}"
    ran = subprocess.run(
        ["/bin/sh", "-c", first[2:]],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    match = _RUN.fullmatch(block.note)
    assert match is not None
    assert ran.returncode == int(match["code"]), ran.stderr
    flags = doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE
    checker = doctest.OutputChecker()
    if not checker.check_output(want, ran.stdout, flags):
        pytest.fail(f"{block}\n--- documented\n{want}--- printed\n{ran.stdout}")


@pytest.mark.parametrize("block", runnable(lab=False), ids=str)
def test_console_block(block: Block) -> None:
    check(block)


@pytest.mark.lab
@pytest.mark.skipif(os.environ.get("PQLATTE_LAB") != "1", reason="set PQLATTE_LAB=1")
@pytest.mark.parametrize("block", runnable(lab=True), ids=str)
def test_console_block_with_the_lab(block: Block) -> None:
    check(block)


def test_help_names_the_documented_exit_codes() -> None:
    text = (ROOT / "docs" / "methodology" / "scanning.md").read_text()
    table = text[text.index("## Exit codes") :]
    codes = re.findall(r"^\| (\d) \|", table, re.M)
    assert codes == ["0", "2", "3", "4", "5"]
    assert "order 2, 4, 3, 5" in table
    shown = " ".join(CliRunner().invoke(app, ["scan", "--help"]).output.split())
    assert "order 2, 4, 3, 5" in shown
