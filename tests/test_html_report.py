import base64
import hashlib
import re
from datetime import UTC, datetime
from html.parser import HTMLParser

import pytest

from pqlatte.classical import ClassicalUse, Family, Role
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.html_report import command, to_html
from pqlatte.report import PackRun, Report, Reproduction, ScopeRef, Skipped
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

T0 = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)
VOID = {"meta", "br"}


class Page(HTMLParser):
    """Checks nesting; keeps tags, attributes and the text of each section."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.open: list[str] = []
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.sections: dict[str, str] = {}
        self.current = ""
        self.feed(html)
        self.close()
        assert self.open == []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag not in VOID:
            self.open.append(tag)

    def handle_endtag(self, tag: str) -> None:
        assert self.open.pop() == tag

    def handle_data(self, data: str) -> None:
        if self.open and self.open[-1] == "h2":
            self.current = data
            self.sections[data] = ""
        elif self.current:
            self.sections[self.current] += data


def evidence(summary: str = "s", outcome: Outcome = Outcome.OBSERVED, **data: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.SELECTED_GROUP,
        engine="openssl-3.5",
        summary=summary,
        outcome=outcome,
        data=dict(data),
        observed_at=T0,
    )


def finding(peer: str, verdict: Verdict, reason: str | None = None) -> Finding:
    items = () if verdict is Verdict.INCONCLUSIVE else (evidence(),)
    return Finding(
        target="h:443", peer_profile=peer, verdict=verdict, evidence=items, reason=reason
    )


def tls(*findings: Finding) -> PackRun:
    return PackRun.from_findings("tls-pq-negotiation", "0.3.0", "h:443", findings)


def checks(*items: Evidence, target: str = "h:443", severity: Severity | None = None) -> PackRun:
    vulns = [
        Vulnerability(
            id="broken",
            title=f"{severity} thing",
            target=target,
            severity=severity,
            evidence=items,
            cves=("CVE-2026-0001",),
            references=("https://example.org/a", "javascript:alert(1)"),
        )
        for _ in [0]
        if severity
    ]
    return PackRun.from_results("kem", "0.1.0", target, [*items, *vulns])


def page(*runs: PackRun, **fields: object) -> Page:
    return Page(to_html(Report.model_validate({"started_at": T0, "runs": runs, **fields})))


def test_empty_report() -> None:
    p = page()
    assert set(p.sections) == {"Vulnerabilities", "What the verdicts mean"}
    assert "That is not proof that there are none" in p.sections["Vulnerabilities"]


def test_range_of_a_target() -> None:
    p = page(
        tls(
            finding("chrome", Verdict.NEGOTIATED),
            finding("old", Verdict.SUPPORTED),
            finding("lost", Verdict.INCONCLUSIVE, "timeout"),
        )
    )
    results = p.sections["Results"]
    assert "supported to negotiated" in results
    assert "some clients unclear" in results
    for line in ("negotiated: chrome", "supported: old", "inconclusive: lost"):
        assert line in results
    assert "lost: timeout" in p.sections["Not assessed"]
    cells = [attrs.get("class") for tag, attrs in p.tags if tag == "i"]
    assert cells == [None, "on", "on", None]
    assert "Client lost: inconclusive" in p.sections["Evidence"]


def test_what_was_not_assessed_is_not_a_result() -> None:
    lost = tls(finding("a", Verdict.INCONCLUSIVE, "timeout"))
    p = page(
        lost,
        PackRun.failed("crash", "1", "h:443", "boom"),
        skipped=(Skipped(pack="loud", target="h:443", reason="not allowed"),),
    )
    assert "Results" not in p.sections
    gaps = p.sections["Not assessed"]
    for text in ("no conclusive result; timeout", "pack failed: boom", "skipped: not allowed"):
        assert text in gaps
    assert "other packs" not in gaps
    other = page(lost, checks(evidence(outcome=Outcome.PASSED)))
    assert "other packs did assess this target" in other.sections["Not assessed"]


def test_vulnerabilities_worst_first() -> None:
    bad = evidence("two keys leak", Outcome.FAILED)
    html = to_html(
        Report(
            started_at=T0,
            runs=(
                checks(bad, severity=Severity.LOW),
                checks(bad, evidence("fine", Outcome.PASSED), severity=Severity.HIGH),
            ),
        )
    )
    p = Page(html)
    text = p.sections["Vulnerabilities"]
    assert text.index("high thing") < text.index("low thing")
    assert "two keys leak" in text
    assert "fine" not in text  # only what failed proves it
    assert "CVE-2026-0001" in text
    assert "<dd>1 high, 1 low</dd>" in html
    assert "1 passed, 1 failed" in p.sections["Results"]


def test_only_web_references_are_links() -> None:
    p = page(checks(evidence(outcome=Outcome.FAILED), severity=Severity.HIGH))
    assert [a["href"] for tag, a in p.tags if tag == "a"] == ["https://example.org/a"]
    assert "javascript:alert(1)" in p.sections["Vulnerabilities"]


def test_a_hostile_server_cannot_write_the_page() -> None:
    attack = "</pre><script>alert(1)</script><img src=x onerror=alert(1)>\"'"
    spoof = "ok \u202egnp.exe\x1b[2J\u2028"
    p = page(
        checks(evidence(attack + spoof, Outcome.FAILED, name=attack, **{attack: "x"})),
        PackRun.failed("crash", "1", attack, attack),
        scope=ScopeRef(name=attack, sha256="0" * 64),
        skipped=(Skipped(pack="p", target=attack, reason=attack),),
        reproduction=Reproduction(targets=(attack,), timeout_s=1),
    )
    assert not {"script", "img"} & {tag for tag, _ in p.tags}
    assert not any(name.startswith("on") for _, attrs in p.tags for name in attrs)
    shown = p.sections["Evidence"]
    assert attack in shown  # nothing is hidden either
    assert "\\u{202e}gnp.exe\\u{001b}[2J\\u{2028}" in shown


def test_nothing_is_loaded_and_the_style_matches_its_hash() -> None:
    html = to_html(Report(started_at=T0))
    p = Page(html)
    policy = next(a["content"] for t, a in p.tags if t == "meta" and "http-equiv" in a)
    style = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
    assert policy is not None
    assert style is not None
    digest = base64.b64encode(hashlib.sha256(style[1].encode()).digest()).decode()
    assert f"default-src 'none'; style-src 'sha256-{digest}'" in policy
    assert not any("style" in attrs or "src" in attrs for _, attrs in p.tags)


def test_classical_cryptography() -> None:
    use = ClassicalUse(target="h:443", family=Family.RSA, role=Role.HOST_KEY, algorithm="RSA-2048")
    p = page(classical=(use,))
    assert "RSA-2048" in p.sections["Classical cryptography to replace"]


def test_evidence_keeps_data_and_artifact() -> None:
    ev = evidence(group="X25519MLKEM768").model_copy(update={"artifact_sha256": "a" * 64})
    shown = page(checks(ev)).sections["Evidence"]
    for text in ('"group": "X25519MLKEM768"', "a" * 64, "openssl-3.5", "2026-12-23 10:00:00 UTC"):
        assert text in shown


@pytest.mark.parametrize(
    ("fields", "scoped", "want"),
    [
        ({"targets": ("h:443",)}, True, "pqlatte scan h:443 --scope scope.toml --timeout 10"),
        (
            {"targets": ("harness:x y",), "packs": ("a", "b"), "peers": ("768",), "timeout_s": 0.5},
            False,
            "pqlatte scan 'harness:x y' --pack a --pack b --peer 768 --timeout 0.5",
        ),
    ],
)
def test_command(fields: dict[str, object], scoped: bool, want: str) -> None:
    r = Reproduction.model_validate({"timeout_s": 10.0, **fields})
    assert command(r, scoped) == want


def test_reproduction() -> None:
    repro = Reproduction(targets=("h:443",), timeout_s=10, python="3.12.3", platform="Linux x")
    p = page(checks(evidence()), reproduction=repro)
    text = p.sections["Run it again"]
    for part in ("pqlatte scan h:443 --timeout 10", "kem 0.1.0", "3.12.3", "Linux x"):
        assert part in text
