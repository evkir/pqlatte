"""tools/documentation_claims.py without Docker: its table must not twist a verdict."""

import importlib
import tomllib
from pathlib import Path
from typing import Any

import pytest

from pqlatte.claims import ClaimFile

ROOT = Path(__file__).parents[1]


@pytest.fixture
def tool(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    return importlib.import_module("documentation_claims")


def checked(verdict: str, reason: str = "seen (details)", **groups: Any) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason, "evidence": [{"data": groups}] if groups else []}


def test_every_image_can_be_started_and_every_claim_checked(tool: Any) -> None:
    claims = tool.load()
    for claim in claims:
        for image in claim["images"]:
            assert tool.server_images.name(image) in tool.server_images.SETUPS
    text = tool.claims_file(claims, "mysql://192.0.2.1:3306")
    parsed = ClaimFile.model_validate(tomllib.loads(text))
    assert [c.id for c in parsed.claim] == [c["id"] for c in claims]
    assert all(c.check is not None for c in parsed.claim)


def test_the_page_has_every_quote_and_no_image_is_missing(tool: Any) -> None:
    page = (ROOT / "docs" / "research" / "documentation-claims.md").read_text(encoding="utf-8")
    for claim in tool.load():
        assert claim.get("says", "") in page
        assert claim["url"] in page
        for image in claim["images"]:
            assert f"`{image}`" in page


def test_result(tool: Any) -> None:
    says: dict[str, Any] = {"says": "x"}
    assert tool.result(says, checked("confirmed")) == ("confirmed", "seen")
    assert tool.result({}, checked("confirmed")) == ("by default", "seen")
    assert tool.result({}, checked("refuted")) == ("not by default", "seen")
    assert tool.result(says | {"denied": True}, checked("confirmed")) == ("refuted", "seen")
    for claim in ({}, says, says | {"denied": True}, says | {"needs": "OpenSSL 3.5"}):
        assert tool.result(claim, checked("inconclusive")) == ("inconclusive", "seen")
    needs = says | {"needs": "OpenSSL 3.5"}
    assert tool.result(needs, checked("confirmed"))[0] == "confirmed"
    assert tool.result(needs, checked("refuted"))[0] == "refuted, or without OpenSSL 3.5"


@pytest.mark.parametrize(
    ("groups", "complete", "expected"),
    [
        (["X25519"], True, ("confirmed", "seen and no other group")),
        (["X25519", "X448"], True, ("refuted", "the server also accepts X448")),
        (["X25519", "X448"], False, ("refuted", "the server also accepts X448")),
        (["X25519"], False, ("inconclusive", "the list of groups is not complete")),
    ],
)
def test_exactly(tool: Any, groups: list[str], complete: bool, expected: tuple[str, str]) -> None:
    claim = {"says": "x", "exactly": True, "algorithms": ["X25519"]}
    found = checked("confirmed", groups=groups, complete=complete)
    assert tool.result(claim, found) == expected


def test_rows_join_only_images_with_the_same_result(tool: Any) -> None:
    claim = {"id": "a", "of": "Doc", "says": "x", "url": "https://d", "images": ["a:1", "b:1", "c"]}
    results = {("a", "a:1"): ("confirmed", "s"), ("a", "b:1"): ("refuted", "s")}
    assert tool.rows([claim], results | {("a", "c"): ("confirmed", "s")}) == [
        "| [Doc](https://d) | “x” | `a:1`, `c` | **confirmed**: s |",
        "| [Doc](https://d) | “x” | `b:1` | **refuted**: s |",
    ]
    del claim["says"]
    assert tool.rows([claim], results)[0] == "| [Doc](https://d) | `a:1` | **confirmed**: s |"
