import shutil
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from pqlatte import documents
from pqlatte.documents import ENV_PDFTOTEXT, DocumentError, Statement, read, sentences

W = 'xmlns:w="urn:w"'
A = 'xmlns:a="urn:a"'
R = 'xmlns:r="urn:r"'


def packed(**parts: str) -> bytes:
    """``word__document`` is the part word/document.xml."""
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name.replace("__", "/") + ".xml", text)
    return out.getvalue()


def pdf(*pages: str) -> bytes:
    """A small PDF; an empty page has no text on it."""
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(len(pages)))
    objects = [
        "<</Type/Catalog/Pages 2 0 R>>",
        f"<</Type/Pages/Kids[{kids}]/Count {len(pages)}>>",
        "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    for i, text in enumerate(pages):
        lines = " T* ".join(f"({line}) Tj" for line in text.split("\n"))
        stream = f"BT /F1 12 Tf 14 TL 72 700 Td {lines} ET" if text else ""
        objects += [
            f"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents {5 + 2 * i} 0 R"
            "/Resources<</Font<</F1 3 0 R>>>>>>",
            f"<</Length {len(stream)}>>stream\n{stream}\nendstream",
        ]
    out = "%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj{body}endobj\n"
    table = "".join(f"{offset:010} 00000 n \n" for offset in offsets)
    size = len(objects) + 1
    end = f"xref\n0 {size}\n0000000000 65535 f \n{table}trailer<</Size {size}/Root 1 0 R>>"
    return f"{out}{end}\nstartxref\n{len(out)}\n%%EOF".encode()


def test_text_joins_wrapped_lines() -> None:
    text = (
        b"Our hybrid key exchange\nis on by default. It uses ML-KEM as well.\n\n- A list item too"
    )
    assert read(text, "a.txt").statements == (
        Statement("Our hybrid key exchange is on by default.", "line 1"),
        Statement("It uses ML-KEM as well.", "line 1"),
        Statement("A list item too", "line 4"),
    )


def test_markdown_without_markup_settings_and_code() -> None:
    text = """---
title: This is no statement at all
---
> [!NOTE]
> We *support* the [hybrid group](https://x.test/a_b) `X25519MLKEM768`.

```bash
openssl s_client -connect a.test:443
```

| Group | is_on by default everywhere |
|---|---|
1. s2n\\-tls is what we use
"""
    assert read(text.encode(), "a.md").statements == (
        Statement("We support the hybrid group X25519MLKEM768.", "line 5"),
        Statement("Group | is_on by default everywhere", "line 11"),
        Statement("s2n-tls is what we use", "line 13"),
    )


def test_html_shows_what_a_reader_sees() -> None:
    page = """<html><head><title>No statement in here</title></head><body>
<script>var a = "TLS 1.2 or higher only";</script>
<p>We <b>only</b> accept
TLS&nbsp;1.3 here.</p>
<table><tr><td>Hybrid groups</td><td>on by default</td></tr></table>
Loose text at the end"""
    assert read(page.encode(), "a.html").statements == (
        Statement("We only accept TLS 1.3 here.", "line 3"),
        Statement("Hybrid groups | on by default", "line 5"),
        Statement("Loose text at the end", "line 6"),
    )


def test_word() -> None:
    box = "<w:p><w:t>A text box says this</w:t></w:p>"
    body = (
        f"<w:p><w:t>Hybrid TLS </w:t><w:r>{box}<w:t>is on</w:t><w:tab/><w:t>now.</w:t></w:r></w:p>"
    )
    data = packed(word__document=f"<w:document {W}><w:p/>{body}</w:document>")
    assert read(data, "A.DOCX").statements == (
        Statement("Hybrid TLS is on now.", "paragraph 2"),
        Statement("A text box says this", "paragraph 3"),
    )


def test_open_document() -> None:
    data = packed(
        content='<o xmlns:t="urn:t"><t:h>A</t:h><t:p>Hybrid <t:s>TLS is</t:s> on.</t:p></o>'
    )
    assert read(data, "a.odt").statements == (Statement("Hybrid TLS is on.", "paragraph 2"),)


def test_slides_in_their_order_with_notes() -> None:
    def slide(text: str) -> str:
        return f"<s {A}><a:p><a:r><a:t>{text}</a:t></a:r></a:p></s>"

    data = packed(
        ppt__slides__slide10=slide("The tenth slide says this"),
        ppt__slides__slide2=slide("The second slide says this"),
        ppt__notesSlides__notesSlide2=slide("A note that says this"),
    )
    assert [s.place for s in read(data, "a.pptx").statements] == [
        "slide 2",
        "slide 10",
        "speaker notes 2",
    ]


def test_sheets() -> None:
    rels = '<r><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></r>'
    cells = """<c r="B2" t="s"><v>0</v></c><c r="C2"><v>768</v></c>
<c r="D2" t="inlineStr"><is><t>It is on by default</t></is></c><c r="E2" t="s"><v>9</v></c>"""
    parts = {
        "xl/workbook.xml": f'<w {R}><sheet name="Answers" r:id="rId1"/></w>',
        "xl/_rels/workbook.xml.rels": rels,
        "xl/sharedStrings.xml": "<s><si><t>We use hybrid </t><t>key exchange</t></si></s>",
        "xl/worksheets/sheet1.xml": f'<w><row r="2">{cells}</row></w>',
    }
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    assert read(out.getvalue(), "a.xlsx").statements == (
        Statement("We use hybrid key exchange", "sheet Answers, cell B2"),
        Statement("It is on by default", "sheet Answers, cell D2"),
    )


def test_csv() -> None:
    data = b'Question,Answer\n17,"Hybrid TLS, on by\ndefault"\n'
    assert read(data, "a.csv").statements == (Statement("Hybrid TLS, on by default", "row 2"),)


@pytest.mark.skipif(shutil.which("pdftotext") is None, reason="needs poppler")
def test_pdf_by_page_and_pages_without_text() -> None:
    document = read(pdf("Hybrid TLS is\non by default.", "", "TLS 1.0 is disabled."), "a.pdf")
    assert document.statements == (
        Statement("Hybrid TLS is on by default.", "page 1"),
        Statement("TLS 1.0 is disabled.", "page 3"),
    )
    assert document.unread == ("page 2",)
    with pytest.raises(DocumentError, match="no text"):
        read(pdf(""), "scan.pdf")
    with pytest.raises(DocumentError, match="pdftotext cannot read it"):
        read(b"%PDF-1.4 nothing", "a.pdf")


def test_pdf_without_its_reader(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(ENV_PDFTOTEXT, str(tmp_path / "missing"))
    with pytest.raises(DocumentError, match="pdftotext failed"):
        read(b"%PDF", "a.pdf")
    monkeypatch.delenv(ENV_PDFTOTEXT)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(DocumentError, match="poppler-utils"):
        read(b"%PDF", "a.pdf")


def test_pdf_reader_that_hangs_or_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = tmp_path / "pdftotext"
    monkeypatch.setenv(ENV_PDFTOTEXT, str(tool))
    monkeypatch.setattr(documents, "_PDF_TIMEOUT_S", 0.2)
    for script, why in (("exec sleep 5", "timed out"), ("exit 3", "no reason given")):
        tool.write_text(f"#!/bin/sh\n{script}\n")
        tool.chmod(0o755)
        with pytest.raises(DocumentError, match=why):
            read(b"%PDF", "a.pdf")


DOCTYPE = '<!DOCTYPE d [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><d>&b;</d>'


@pytest.mark.parametrize(
    ("name", "data", "why"),
    [
        ("a.exe", b"", "unknown format '.exe'"),
        ("noname", b"", "unknown format 'noname'"),
        ("a.txt", b" \n", "no text"),
        ("a.docx", b"not a zip", "damaged"),
        ("a.docx", packed(other="<a/>"), "is missing"),
        ("a.docx", packed(word__document="<a>"), "damaged"),
        ("a.docx", packed(word__document=DOCTYPE), "document type"),
        ("a.pptx", packed(other="<a/>"), "no slides"),
    ],
)
def test_files_that_are_refused(name: str, data: bytes, why: str) -> None:
    with pytest.raises(DocumentError, match=why):
        read(data, name)


def test_other_encodings_cannot_hide_a_document_type() -> None:
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("word/document.xml", DOCTYPE.encode("utf-16"))
    with pytest.raises(DocumentError, match="not UTF-8"):
        read(out.getvalue(), "a.docx")


def test_sizes_are_limited_also_after_unpacking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(documents, "MAX_BYTES", 1000)
    data = packed(word__document=f"<a>{' ' * 5000}</a>")
    assert len(data) < 1000
    with pytest.raises(DocumentError, match=r"word/document\.xml is too large"):
        read(data, "a.docx")
    with pytest.raises(DocumentError, match="the file is too large"):
        read(b"a" * 1001, "a.txt")


def test_sentences() -> None:
    text = "We use TLS 1.3, e.g. Hybrid groups. It is on.  Is it? Yes."
    assert sentences(text) == ["We use TLS 1.3, e.g. Hybrid groups.", "It is on.", "Is it?", "Yes."]
