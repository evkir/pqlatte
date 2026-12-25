"""The text of a vendor's documents, statement by statement, with the place of each.

Text, Markdown, HTML, CSV, Word, PowerPoint, Excel, OpenDocument text and PDF. The files come from
outside: sizes are limited, XML with a document type is refused, and PDF is read by
``pdftotext`` in a process of its own.
"""

import csv
import os
import re
import shutil
import subprocess
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from html.parser import HTMLParser
from io import BytesIO, StringIO
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET

ENV_PDFTOTEXT = "PQLATTE_PDFTOTEXT"
MAX_BYTES = 64 << 20  # a file, and a part of one after unpacking
_PDF_TIMEOUT_S = 120

# A block is what stands between two breaks: a paragraph, a list item, a row.
type Block = tuple[str, str]  # text, place


class DocumentError(ValueError):
    """A document that cannot be read."""


@dataclass(frozen=True)
class Statement:
    text: str
    place: str  # "page 3", "line 12", "slide 4", "sheet Answers, cell C7"


@dataclass(frozen=True)
class Document:
    name: str
    statements: tuple[Statement, ...]
    unread: tuple[str, ...] = ()  # parts without text, such as scanned pages


# --- plain text ------------------------------------------------------------------

_ITEM = re.compile(r"^\s*(?:[-*+•▪●]|\d{1,3}[.)])\s+")
_RULE = re.compile(r"^[\s|:=_*-]*$")
_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_MARKUP = re.compile(r"(\*\*|__|`|(?<!\w)[*_](?=\w)|(?<=\w)[*_](?!\w))")


_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")


def _paragraphs(text: str, first: int = 1) -> Iterator[tuple[str, int]]:
    """Wrapped lines joined, with the number of the first one."""
    lines: list[str] = []
    start = first
    for number, raw in enumerate([*text.split("\n"), ""], start=first):
        line = raw.strip()
        alone = line.startswith(("#", "|"))
        if lines and (alone or _RULE.match(line) or _ITEM.match(raw)):
            yield " ".join(lines), start
            lines = []
        if _RULE.match(line):
            continue
        if not lines:
            start = number
        lines.append(_ITEM.sub("", line))
        if alone:
            yield " ".join(lines), start
            lines = []


def _plain(data: bytes) -> Iterator[Block]:
    text = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    for paragraph, line in _paragraphs(text):
        yield paragraph, f"line {line}"


# Front matter and code blocks: settings and commands, not statements.
_NO_PROSE = re.compile(
    r"\A---\n.*?\n---$|^ *(```+|~~~+)[^\n]*\n.*?^ *\1`*~* *$", re.DOTALL | re.MULTILINE
)
_QUOTED = re.compile(r"^ *(?:> ?)+(?:\[!\w+\])?", re.MULTILINE)


def _markdown(data: bytes) -> Iterator[Block]:
    source = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    prose = _NO_PROSE.sub(lambda m: "\n" * m[0].count("\n"), source)  # keeps the line numbers
    for text, place in _plain(_QUOTED.sub("", prose).encode()):
        clean = _ESCAPE.sub(r"\1", _MARKUP.sub("", _LINK.sub(r"\1", text.lstrip("# "))))
        yield clean.strip("| "), place


class _Html(HTMLParser):
    _BREAK = frozenset(
        {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article"}
        | {"table", "ul", "ol", "dl", "dt", "dd", "blockquote", "pre"}
    )
    _SKIP = frozenset({"script", "style", "template", "noscript", "head"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[Block] = []
        self._text: list[str] = []
        self._line = 1
        self._skipping = 0

    def _end(self) -> None:
        text = " ".join("".join(self._text).split())
        if text:
            self.blocks.append((text, f"line {self._line}"))
        self._text = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._skipping += tag in self._SKIP
        if tag in self._BREAK:
            self._end()
        elif tag in {"td", "th"}:
            self._text.append(" | " if "".join(self._text).strip() else "")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self._skipping:
            self._skipping -= 1
        if tag in self._BREAK:
            self._end()

    def handle_data(self, data: str) -> None:
        if self._skipping:
            return
        if not "".join(self._text).strip():
            self._line = self.getpos()[0] + len(data) - len(data.lstrip("\n"))
        self._text.append(data)

    def close(self) -> None:
        super().close()
        self._end()


def _html(data: bytes) -> Iterator[Block]:
    parser = _Html()
    parser.feed(data.decode("utf-8-sig", errors="replace"))
    parser.close()
    yield from parser.blocks


# --- office files ----------------------------------------------------------------


def _part(archive: zipfile.ZipFile, name: str) -> ET.Element:
    try:
        with archive.open(name) as file:
            data = file.read(MAX_BYTES + 1)
    except KeyError:
        raise DocumentError(f"{name} is missing: not the format its name says") from None
    if len(data) > MAX_BYTES:
        raise DocumentError(f"{name} is too large")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DocumentError(f"{name} is not UTF-8") from None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise DocumentError(f"{name} has a document type, which office files do not")
    # Without a document type there are no entities to expand.
    return ET.fromstring(text)  # noqa: S314


def _tag(element: ET.Element) -> str:
    return element.tag.rpartition("}")[2]


def _all(root: ET.Element, tag: str) -> Iterator[ET.Element]:
    return (e for e in root.iter() if _tag(e) == tag)


def _text_of(element: ET.Element) -> str:
    """``t`` holds text in all three Office formats; tabs and breaks separate words.

    A paragraph inside, such as a text box of Word, is a paragraph of its own.
    """
    if _tag(element) == "t":
        return element.text or ""
    if _tag(element) in {"tab", "br", "cr"}:
        return " "
    return "".join(_text_of(e) for e in element if _tag(e) != "p")


def _numbered(archive: zipfile.ZipFile, pattern: str) -> list[tuple[int, str]]:
    found = ((re.fullmatch(pattern, n), n) for n in archive.namelist())
    return sorted((int(m[1]), n) for m, n in found if m)


def _docx(data: bytes) -> Iterator[Block]:
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for i, p in enumerate(_all(_part(archive, "word/document.xml"), "p"), start=1):
            yield _text_of(p), f"paragraph {i}"


def _odt(data: bytes) -> Iterator[Block]:
    with zipfile.ZipFile(BytesIO(data)) as archive:
        root = _part(archive, "content.xml")
    paragraphs = (e for e in root.iter() if _tag(e) in {"p", "h"})
    for i, p in enumerate(paragraphs, start=1):
        yield "".join(p.itertext()), f"paragraph {i}"


def _pptx(data: bytes) -> Iterator[Block]:
    with zipfile.ZipFile(BytesIO(data)) as archive:
        slides = _numbered(archive, r"ppt/slides/slide(\d+)\.xml")
        notes = _numbered(archive, r"ppt/notesSlides/notesSlide(\d+)\.xml")
        if not slides:
            raise DocumentError("it has no slides")
        for kind, parts in (("slide", slides), ("speaker notes", notes)):
            for number, name in parts:
                for p in _all(_part(archive, name), "p"):
                    yield _text_of(p), f"{kind} {number}"


def _xlsx(data: bytes) -> Iterator[Block]:
    with zipfile.ZipFile(BytesIO(data)) as archive:
        shared: list[str] = []
        if "xl/sharedStrings.xml" in archive.namelist():
            shared = [_text_of(si) for si in _all(_part(archive, "xl/sharedStrings.xml"), "si")]
        links = {
            r.get("Id"): r.get("Target", "")
            for r in _all(_part(archive, "xl/_rels/workbook.xml.rels"), "Relationship")
        }
        for sheet in _all(_part(archive, "xl/workbook.xml"), "sheet"):
            link = next((v for k, v in sheet.attrib.items() if k.endswith("}id")), None)
            path = str(PurePosixPath("xl") / links.get(link, "").removeprefix("/xl/"))
            for cell in _all(_part(archive, path), "c"):
                yield _cell(cell, shared), f"sheet {sheet.get('name')}, cell {cell.get('r')}"


def _csv(data: bytes) -> Iterator[Block]:
    rows = csv.reader(StringIO(data.decode("utf-8-sig", errors="replace"), newline=""))
    for number, row in enumerate(rows, start=1):
        for cell in row:
            yield cell, f"row {number}"


def _cell(cell: ET.Element, shared: list[str]) -> str:
    if cell.get("t") == "inlineStr":
        return _text_of(cell).strip()
    value = next((v.text or "" for v in _all(cell, "v")), "")
    if cell.get("t") == "s" and value.isdigit() and int(value) < len(shared):
        return shared[int(value)].strip()
    return value


# --- PDF -------------------------------------------------------------------------


def _pdf(data: bytes) -> Iterator[Block]:
    """One block per paragraph; a page without text gives an empty block."""
    tool = os.environ.get(ENV_PDFTOTEXT) or shutil.which("pdftotext")
    if tool is None:
        raise DocumentError(f"PDF needs pdftotext (package poppler-utils), or ${ENV_PDFTOTEXT}")
    try:
        done = subprocess.run(  # noqa: S603 - the operator names the program
            [tool, "-q", "-enc", "UTF-8", "-", "-"],
            input=data,
            capture_output=True,
            timeout=_PDF_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DocumentError(f"pdftotext failed: {exc}") from None
    if done.returncode != 0:
        why = done.stderr.decode(errors="replace").strip().partition("\n")[0]
        raise DocumentError(f"pdftotext cannot read it: {why or 'no reason given'}")
    pages = done.stdout.decode("utf-8", errors="replace").split("\f")[:-1]
    for number, page in enumerate(pages, start=1):
        if not page.strip():
            yield "", f"page {number}"
        for text, _ in _paragraphs(page):
            yield text, f"page {number}"


# --- the whole -------------------------------------------------------------------

_READERS: dict[str, Callable[[bytes], Iterable[Block]]] = {
    ".txt": _plain,
    ".md": _markdown,
    ".mdx": _markdown,
    ".html": _html,
    ".htm": _html,
    ".docx": _docx,
    ".odt": _odt,
    ".pptx": _pptx,
    ".xlsx": _xlsx,
    ".csv": _csv,
    ".pdf": _pdf,
}
FORMATS = tuple(_READERS)
_SENTENCE = re.compile(r"(?<=[.!?])[\"”)]?\s+(?=[\"“(]?[A-Z0-9])")
# The dot of an abbreviation or a number ends no sentence.
_ABBREVIATION = re.compile(r"\b(?:e\.g|i\.e|etc|vs|approx|incl|No|Inc|Ltd|Corp)\.$")


# Less is a heading, a label or a cell of an inventory, and claims nothing.
_MIN_WORDS = 4


def sentences(text: str) -> list[str]:
    out: list[str] = []
    for part in _SENTENCE.split(" ".join(text.split())):
        if out and _ABBREVIATION.search(out[-1]):
            out[-1] += f" {part}"
        elif part:
            out.append(part)
    return out


def read(data: bytes, name: str) -> Document:
    """Raises DocumentError if the format is not known or the file is damaged."""
    suffix = Path(name).suffix.lower()
    if suffix not in _READERS:
        raise DocumentError(f"unknown format {suffix or name!r} (known: {', '.join(FORMATS)})")
    if len(data) > MAX_BYTES:
        raise DocumentError("the file is too large")
    try:
        blocks = list(_READERS[suffix](data))
    except (zipfile.BadZipFile, ET.ParseError, csv.Error, RuntimeError, NotImplementedError) as exc:
        raise DocumentError(f"the file is damaged or encrypted: {exc}") from None
    if not any(text.strip() for text, _ in blocks):
        raise DocumentError("it has no text (a scan needs text recognition first)")
    statements = tuple(
        Statement(s, place)
        for text, place in blocks
        for s in sentences(text)
        if len(s.split()) >= _MIN_WORDS
    )
    unread = tuple(place for text, place in blocks if not text and suffix == ".pdf")
    return Document(name, statements, unread)
