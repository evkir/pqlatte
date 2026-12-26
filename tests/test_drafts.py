import tomllib
from datetime import date

import pytest

from pqlatte.claims import Check, ClaimFile
from pqlatte.documents import Document, Statement
from pqlatte.drafts import MAX_QUOTE, NO_RULE, draft, interpret, to_toml

TODAY = date(2026, 12, 25)
HYBRID = "X25519MLKEM768"


def checks(text: str) -> list[tuple[str, str]]:
    """Each suggested check with its algorithms or its version."""
    return [
        (r.check.value, ",".join(r.algorithms) or (r.minimum.value if r.minimum else r.protocol))
        for r in interpret(text, TODAY)
        if r.check
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Hybrid post-quantum key exchange is on by default.", ("pq-by-default", "tls")),
        (f"Hybrid TLS ({HYBRID}) live on APIs and web.", ("pq-by-default", "tls")),
        ("All connections use quantum-safe TLS.", ("pq-by-default", "tls")),
        ("The front door offers hybrid key exchange by default.", ("pq-by-default", "tls")),
        (f"{HYBRID} is included in the default ECDH curves.", ("pq-by-default", "tls")),
        (f"We negotiate {HYBRID} whenever the peer supports it.", ("pq-by-default", "tls")),
        (
            "Without any TLS option, the proxy negotiates a post-quantum hybrid key exchange"
            " with every TLS 1.3 client that offers one.",
            ("pq-by-default", "tls"),
        ),
        ("SSH connections use mlkem768x25519-sha256 by default.", ("pq-by-default", "ssh")),
        ("The gateway only accepts hybrid post-quantum key exchange.", ("pq-only", "tls")),
        ("TLS uses ML-KEM without any classical fallback.", ("pq-only", "tls")),
        (f"Our TLS endpoints support {HYBRID}.", ("accepts", HYBRID)),
        ("The server supports ML-KEM-1024 for TLS.", ("accepts", "SecP384r1MLKEM1024")),
        (
            "SSH supports sntrup761x25519-sha512@openssh.com.",
            ("accepts", "sntrup761x25519-sha512@openssh.com"),
        ),
        ("All traffic uses TLS 1.2 or higher.", ("min-version", "tls1.2")),
        ("TLSv1.2+ is required.", ("min-version", "tls1.2")),
        ("The minimum supported version is TLS 1.2.", ("min-version", "tls1.2")),
        ("By default, only TLSv1.2 and TLSv1.3 are enabled.", ("min-version", "tls1.2")),
        ("We accept TLS 1.3 only.", ("min-version", "tls1.3")),
        ("TLS 1.0 and 1.1 are disabled on all endpoints.", ("min-version", "tls1.2")),
        ("We have disabled TLS 1.0.", ("min-version", "tls1.1")),
        ("We do not support SSLv3.", ("min-version", "tls1.0")),
        ("TLS 1.0 is no longer accepted.", ("min-version", "tls1.1")),
        ("We do not support SSLv2 and SSLv3.", ("min-version", "tls1.0")),
        ("Versions before TLS 1.0, namely SSL 2 and 3, are disabled.", ("min-version", "tls1.0")),
        ("All versions older than TLSv1.2 are disabled.", ("min-version", "tls1.2")),
        ("Our certificates are signed with ML-DSA-65.", ("pq-certificate", "tls")),
        ("The gateway presents an ML-DSA-65 certificate.", ("pq-certificate", "tls")),
    ],
)
def test_what_can_be_tested(text: str, expected: tuple[str, str]) -> None:
    assert checks(text) == [expected]


def test_a_sentence_can_say_two_things() -> None:
    text = f"We accept TLS 1.2 or higher, and {HYBRID} is on by default."
    assert checks(text) == [("min-version", "tls1.2"), ("pq-by-default", "tls")]


@pytest.mark.parametrize(
    ("text", "note"),
    [
        ("We will enable hybrid key exchange by default.", "future"),
        ("Hybrid key exchange is enabled on all servers from 2028.", "future"),
        ("Hybrid key exchange is on our roadmap.", "future"),
        ("Post-quantum key exchange is not enabled by default.", "negated"),
        ("We don’t support post-quantum key exchange yet.", "negated"),  # noqa: RUF001
        ("Without a new licence, there is no hybrid key exchange.", "negated"),
        ("Our TLS servers support post-quantum key exchange.", "no group is named"),
        ("Post-quantum key exchange is enabled between our data centers.", "internal"),
        ("Certificates with ML-DSA are available in beta.", "as an option"),
        ("Our TLS certificates do not use ML-DSA yet.", "negated"),
        ("Our post-quantum programme is overseen by the board.", NO_RULE),
        ("To test it, connect with X25519MLKEM768 enabled.", NO_RULE),
        ("Present an ML-DSA certificate in the client.", NO_RULE),
        ("Cloudflare presents an ML-DSA client certificate.", NO_RULE),
        (f"Hybrid key exchange is on by default. {'x ' * 200}", NO_RULE),
        ("The following default TLS option only accepts post-quantum clients.", NO_RULE),
        ("As it only allows post-quantum key exchange, this TLS option logs nothing.", NO_RULE),
    ],
)
def test_post_quantum_but_nothing_to_test(text: str, note: str) -> None:
    (reading,) = interpret(text, TODAY)
    assert reading.check is None
    assert note in reading.note


@pytest.mark.parametrize(
    "text",
    [
        "Customers can enforce TLS 1.3 only.",
        "We recommend TLS 1.2 or higher.",
        "Ensure your applications use TLS 1.2 or later.",
        "We will require TLS 1.3 from June.",
        "TLS_AES_128_GCM_SHA256 (TLS 1.3 only)",
        "Our server no longer enables SSLv3 by default.",
        "TLS 1.3 is the newest version of the protocol.",
        "SSLv2 is no longer supported.",
        "SSLv2 doesn't block disabled ciphers.",
        "Is hybrid post-quantum key exchange on by default?",
        "Our staff is trained every year.",
        "This option enforces use of TLSv1.2 only on connections of this listener.",
        "The example below only accepts TLSv1.3.",
        "TLSv1.3 only supports 5 cipher suites:",
    ],
)
def test_no_statement_for_us(text: str) -> None:
    assert interpret(text, TODAY) == []


def test_tls_13_for_hybrid_groups_is_no_minimum() -> None:
    assert checks("Hybrid key exchange methods require TLS 1.3.") == []


def document(*texts: str, name: str = "a.pdf") -> tuple[Document, str]:
    statements = tuple(Statement(t, f"page {i}") for i, t in enumerate(texts, start=1))
    return Document(name, statements), "ab" * 32


TEXTS = (
    'Hybrid key exchange ("X25519MLKEM768")\x7f is\ton by default \\o/.',
    "TLS 1.0 and 1.1 are disabled.",
    "SSH connections use mlkem768x25519-sha256 by default.",
    "TLS supports X25519MLKEM768.",
    "ML-DSA certificates will follow.",
    "Our PQC programme\nversion = 2",
)


def test_the_file_quotes_word_for_word() -> None:
    drafts = draft([document(*TEXTS), document(TEXTS[0], name="b.pdf")], TODAY)
    assert drafts.sentences == len(TEXTS) + 1
    text = to_toml(drafts, 'ACME "answers"', "gw.test:443")
    raw = tomllib.loads(text)
    assert raw["draft"] is True
    file = ClaimFile.model_validate(raw)
    assert file.name == 'ACME "answers"'
    assert [d.name for d in file.document] == ["a.pdf", "b.pdf"]
    # The sentence that both files have is there once.
    assert [c.id for c in file.claim] == [
        "pq-by-default-1",
        "min-version-1",
        "pq-by-default-2",
        "accepts-1",
        "statement-1",
    ]
    assert tuple(c.says for c in file.claim) == TEXTS[:5]
    assert file.claim[0].source == "a.pdf, page 1"
    assert file.claim[3].wanted == (HYBRID,)
    assert file.claim[1].target == "gw.test:443"
    # An SSH server is somewhere else, so its check waits as a comment.
    assert file.claim[2].check is None
    assert '# protocol = "ssh"\n# check = "pq-by-default"' in text
    assert "# - a.pdf, page 6: Our PQC programme version = 2\n" in text


def test_without_a_target_no_check_is_active() -> None:
    text = to_toml(draft([document(*TEXTS)], TODAY), "n", None)
    assert all(c.check is None for c in ClaimFile.model_validate(tomllib.loads(text)).claim)
    assert '# target = "HOST:PORT"\n# check = "min-version"\n# minimum = "tls1.2"' in text


def test_long_quotes_are_cut_visibly() -> None:
    drafts = draft([document("ML-KEM by default. " + "x" * MAX_QUOTE)], TODAY)
    assert drafts.claims == []
    assert Check.PQ_BY_DEFAULT not in {i.reading.check for i in drafts.unmatched}
