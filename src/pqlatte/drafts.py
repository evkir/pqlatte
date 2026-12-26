"""Draft a claims file from a vendor's documents.

Fixed rules, no language model: the same document gives the same draft, nothing leaves the
machine, and every claim is a sentence of the document, word for word. The price is that a
rule knows only the ways of saying things that it was written for, and that it does not
understand. So the result is a draft: `pqlatte claims check` refuses it until somebody has
compared each check with its quote and removed the line ``draft = true``.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date

from pqlatte.claims import Check
from pqlatte.documents import Document
from pqlatte.ssh import PQ_KEX
from pqlatte.tls import PQ_GROUPS
from pqlatte.tls_suites import Version

MAX_QUOTE = 1000
# A longer sentence is a list or a table that lost its shape. Words far apart in it say
# nothing together.
_MAX_READ = 400
NO_RULE = "no rule fits: read it"


def _any(*words: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-])(?:{'|'.join(words)})(?!\w)", re.IGNORECASE)


_ADJECTIVE = r"(?:post[- ]quantum|quantum[- ](?:safe|resistant|secure))"
_KEM = r"(?:ml-?kem|(?:crystals-)?kyber)(?:[- ]?\d+)?"
_GROUP = "|".join(sorted((re.escape(g) for g in PQ_GROUPS), key=len, reverse=True))
_KEX = "|".join(sorted((re.escape(k) for k in PQ_KEX), key=len, reverse=True))
_PQ = _any(
    r"post[- ]?quantum(?:-\w+)?",
    r"pqc?",
    r"pq/t",
    r"hybrid key[- ](?:exchange|agreement|establishment)s?",
    r"quantum[- ](?:safe|resistant|resistance|secure|proof|ready|readiness)",
    _KEM,
    _GROUP,
    _KEX,
    r"(?:ml|slh|fn)-?dsa(?:-\w+)*",
    r"(?:crystals-)?dilithium\d?",
    r"sphincs\+?",
    r"fips[- ]?20[345]",
    r"harvest[- ]now",
    r"crqc",
)
_KEY_EXCHANGE = _any(
    r"key[- ](?:exchange|agreement|establishment|encapsulation)s?",
    r"(?:tls|https|ssh|connections?|handshakes?|sessions?|traffic)",
    r"in transit",
    r"hybrid",
    _KEM,
    _GROUP,
    _KEX,
)
_PLANNED = _any(
    *(
        "will",
        r"plans? (?:to|on|for)",
        "planned",
        "planning",
        "intends?",
        "aims?",
        "expects?",
        "expected",
    ),
    *("roadmap", "upcoming", "soon", "adopting", "evaluating", "considering", "exploring"),
    r"working (?:on|towards?)",
    r"(?:in|under) (?:\w+ )?(?:development|progress)",
    r"begin(?:s|ning)? to",
    r"(?:would|should|could|may|might)",
    "if",
)
# Manuals tell the reader what to do. That is no statement about what a server does.
_ADVICE = re.compile(
    r"(?:^|[:—] |> )(?:to \w+|add|check|choose|configure|create|enable|ensure|follow|for a|generate"
    r"|make sure|present|refer|restart|run|see|select|set|test|turn on|update|upload|use|verify"
    r"|if|when|once) "
    r"|\b(?:recommend\w*|ensure|best practice|customers? (?:should|must)|transitioning)\b",
    re.IGNORECASE,
)
# What one option or an example does says nothing about a server that does not use it.
_ABOUT_AN_OPTION = re.compile(
    r"\b(?:this|these|the following) (?:[\w.-]+ ){0,3}"
    r"(?:options?|settings?|directives?|parameters?|examples?|keywords?)\b"
    r"|\bexamples? below\b",
    re.IGNORECASE,
)
_CERTIFICATE = re.compile(
    r"\bcertificates?\b[^.;:]* (?:is|are|uses?|using|with|carry|have|has) [^.;:]*"
    r"(?:ml|slh|fn)-?dsa"
    r"|\b(?:uses?|using|serves?|presents?|has|have|deployed) [^.;:]*(?:ml|slh|fn)-?dsa[^.;:]*"
    r" certificates?\b",
    re.IGNORECASE,
)
_OTHER_CERTIFICATE = _any(r"client[- ]certificates?", r"certificate authorit(?:y|ies)", "mtls")
_CIPHER = re.compile(r"\b(?:TLS|SSL)_[A-Z]")
_YEAR = re.compile(r"(?<![\w.-])20\d\d(?![\w-])")
_NEGATED = _any(
    *("not", "no", "never", "none", "neither", "cannot", "without", "unsupported", "lacks?"),
    r"\w+n['’]t",  # noqa: RUF001 - as word processors write it
    r"yet to",
)
_OPTION = _any(
    r"(?:can|able to) (?:be |also )?\w+",
    *("beta", "preview", "flag"),
    *("optional", "optionally", "opt[- ]in", "supports?", "supported", "supporting"),
    *("available", "availability", "offers?", "offered"),
)
_DEFAULT = _any(
    *("by default", "always", "everywhere", "automatically"),
    r"(?:on|as) (?:the )?default",
    r"(?:is|are|been|has|have) (?:now |already |fully )?(?:enabled|active|activated|deployed)",
    r"(?:is|are) (?:now |already |fully )?(?:protected|secured|encrypted)",
    r"on (?:all|every)",
    r"(?:in|part of) the default",
    r"(?:live|in production)",
    rf"(?:uses?|negotiates?) (?:\w+ ){{0,2}}(?:hybrid|{_ADJECTIVE}|pqc?|{_GROUP}|{_KEM})",
)
# Whoever asks for it gets it. These words say nothing about options or refusals.
_WHOEVER_ASKS = re.compile(
    r"\bwhenever (?:the |a |an )?(?:[\w.-]+ ){1,2}(?:supports?|offers?) (?:it|them|one)\b"
    r"|\b(?:clients?|peers?|browsers?) (?:that|which) (?:supports?|offers?) (?:it|them|one)\b"
    r"|^without (?:any |an? )?(?:[\w.-]+ ){1,3}?(?:options?|settings?|configuration|changes?),",
    re.IGNORECASE,
)
# A scan from outside says nothing about it.
_INTERNAL = _any("internal(?:ly)?", r"service-to-service", r"between (?:our )?data ?cent(?:er|re)s")
_ONLY = _any(
    r"(?:pqc?|post-quantum|hybrid|ml-?kem)[- ]only",
    r"(?<!not )(?:only|exclusively) (?:(?:accept|allow|use|negotiate|permit)s? (?:[\w.]+ ){0,6}?)?"
    rf"(?:hybrid|{_ADJECTIVE}|pqc?|{_GROUP}|{_KEM})",
    r"(?:no|without)(?: a| any)? (?:classical )?fallback",
    r"no classical key[- ]\w+",
    r"classical(?:-only)? (?:[\w-]+ ){1,5}(?:disabled|rejected|refused|removed|blocked)",
)
_VERB = r"(?:support|accept|allow|us|enabl|offer|negotiat|permit)\w*"
_V = r"(?:tls|ssl)[- ]?(?:v(?:ersion)?[- ]?)?(\d(?:\.\d)?)"
_AND_NEWER = re.compile(
    rf"(?:{_V}(?:\+| (?:or|and|&) (?:higher|later|above|newer|greater|up)\b)"
    r"|(?:minimum|at least|requires?|required|enforces?|no (?:lower|older|less) than"
    r"|only (?:accept|allow|support|use|negotiate|permit)s?)"
    rf"(?: (?:of|is|version|the|use|supported|accepted|allowed|tls)){{0,5}} {_V}"
    rf"|{_V} (?:only(?! {_VERB}| (?:has|have|works?|defines?)\b)"
    r"|is (?:the minimum|required|enforced|mandatory)))",
    re.IGNORECASE,
)
# "Only TLS 1.2 and TLS 1.3 are enabled."
_ONLY_THESE = re.compile(
    rf"\bonly {_V}(?:(?:,| and| or|, and) {_V})+ (?:is|are) "
    r"(?:enabled|accepted|allowed|supported|permitted)\b",
    re.IGNORECASE,
)
_OLD = re.compile(r"\b(tls|ssl)[- ]?v?((?:1\.[01]|[23](?:\.0)?)(?!\.?\d))", re.IGNORECASE)
# "Everything before TLS 1.2 is disabled": the version named is still accepted.
_BEFORE = re.compile(
    rf"\b(?:before|below|prior to|(?:older|earlier|lower) than) {_V}", re.IGNORECASE
)
_VERSIONS = {
    "1.0": Version.TLS1_0,
    "1.1": Version.TLS1_1,
    "1.2": Version.TLS1_2,
    "1.3": Version.TLS1_3,
}
_OLD_MORE = re.compile(r"(?:,|and|or|/) *(?:v?)(1\.[01])(?![\d.])")
_OFF = (
    r"(?:disabled|removed|retired|dropped|refused|rejected|blocked|unsupported|prohibited"
    r"|disallowed|turned off|switched off)"
)
_NO = r"(?:not|never|no longer|cannot be|\w+n['’]t)(?: be)?"  # noqa: RUF001
# Before the old version, as in "we disabled TLS 1.0", or after it.
_GONE = re.compile(
    rf"(?:\b(?:{_OFF}|{_NO} {_VERB})(?: (?:for|the|versions?|any|older|legacy))*"
    rf" (?:tls|ssl)[- ]?v?\d"
    rf"|\b(?:tls|ssl)[- ]?v?\d[^.;:]*(?:\.\d[^.;:]*)*?"
    rf" (?:(?:is|are|been|were|was|be) (?:\w+ )?{_OFF}|{_NO} (?:\w+ )?{_VERB}))",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Reading:
    """What the rules make of one sentence."""

    note: str  # for the person who reviews the draft
    check: Check | None = None
    protocol: str = "tls"
    algorithms: tuple[str, ...] = ()
    minimum: Version | None = None


@dataclass(frozen=True)
class Draft:
    quote: str
    source: str
    reading: Reading


@dataclass
class Drafts:
    documents: list[tuple[str, str]] = field(default_factory=list)  # name, SHA-256
    items: list[Draft] = field(default_factory=list)
    sentences: int = 0  # looked at

    @property
    def claims(self) -> list[Draft]:
        return [i for i in self.items if i.reading.note != NO_RULE]

    @property
    def unmatched(self) -> list[Draft]:
        """About post-quantum cryptography, but no rule knows what they say."""
        return [i for i in self.items if i.reading.note == NO_RULE]


def _planned(text: str, today: date) -> bool:
    later = any(int(y) >= today.year + 1 for y in _YEAR.findall(text))
    return later or _PLANNED.search(text) is not None


def _oldest_left(text: str) -> Version | None:
    """The oldest version that a sentence about removed versions leaves."""
    if m := _BEFORE.search(text):
        return _VERSIONS.get(m[1])
    old = [
        (name.lower(), number[0] if name.lower() == "ssl" else number)
        for name, number in _OLD.findall(text)
    ]
    if ("tls", "1.1") in old or (old and "1.1" in _OLD_MORE.findall(text)):
        return Version.TLS1_2
    if ("tls", "1.0") in old:
        return Version.TLS1_1
    return Version.TLS1_0 if ("ssl", "3") in old else None  # no check looks at SSL 2.0


def _minimum(text: str) -> Version | None:
    """The oldest version that is still accepted, if the sentence says so."""
    if m := _ONLY_THESE.search(text):
        return _VERSIONS.get(min(re.findall(r"\d\.\d", m[0]), default=""))
    if (m := _AND_NEWER.search(text)) and not _NEGATED.search(text):
        if m[1] is None and _PQ.search(text):
            return None  # "hybrid groups require TLS 1.3" is not about the server
        return _VERSIONS.get(next(g for g in m.groups() if g))
    if not _GONE.search(text) or re.search(r"\bby default\b", text, re.IGNORECASE):
        return None
    return _oldest_left(text)


def _named(text: str, ssh: bool) -> tuple[tuple[str, ...], str]:
    """Algorithms the sentence names, as `accepts` wants them, and a remark."""
    if ssh:
        names = [k for k in sorted(PQ_KEX) if re.search(rf"(?<!\w){re.escape(k)}(?![\w@])", text)]
        return tuple(names), ""
    lower = text.lower()
    exact = [
        g
        for g in sorted(PQ_GROUPS)
        if not g.startswith("MLKEM") and re.search(rf"(?<!\w){g.lower()}(?!\d)", lower)
    ]
    if exact:
        return tuple(exact), ""
    sizes = {n for n in re.findall(r"ml-?kem[- ]?(\d+)", lower) if n in {"768", "1024"}}
    usual = {"768": "X25519MLKEM768", "1024": "SecP384r1MLKEM1024"}
    remark = "the quote names ML-KEM, not the hybrid group: the usual one is assumed"
    return tuple(usual[n] for n in sorted(sizes)), remark if sizes else ""


def _key_exchange(text: str) -> Reading | None:
    ssh = re.search(r"\b(?:open)?ssh\b", text, re.IGNORECASE) is not None
    protocol = "ssh" if ssh else "tls"
    text = _WHOEVER_ASKS.sub(" ", text)
    if _ONLY.search(text):
        return Reading("says that nothing classical is accepted", Check.PQ_ONLY, protocol)
    if _NEGATED.search(text):
        return Reading("a negated sentence: read it")
    names, remark = _named(text, ssh)
    if _OPTION.search(text) and not re.search(r"\bby default\b", text, re.IGNORECASE):
        if names:
            note = remark or "says that it is supported, not that clients get it"
            return Reading(note, Check.ACCEPTS, protocol, algorithms=names)
        return Reading("supported, but no group is named: ask which, then use accepts")
    if _DEFAULT.search(text):
        return Reading("says that clients get it", Check.PQ_BY_DEFAULT, protocol)
    return None


def interpret(text: str, today: date | None = None) -> list[Reading]:
    """What can be tested in a sentence. Empty if it is not about our subject."""
    if text.endswith("?"):  # a questionnaire: the vendor claims nothing by the question
        return []
    now = today or date.today()
    skipped = (_ADVICE, _ABOUT_AN_OPTION, _CIPHER)
    if len(text) > _MAX_READ or any(rule.search(text) for rule in skipped):
        return [Reading(NO_RULE)] if _PQ.search(text) else []
    planned = _planned(text, now)
    readings: list[Reading] = []
    minimum = _minimum(text)
    if minimum is not None and not planned and not re.search(r"\bcan\b", text, re.IGNORECASE):
        note = f"says that nothing older than {minimum.label} is accepted"
        readings.append(Reading(note, Check.MIN_VERSION, minimum=minimum))
    if not _PQ.search(text):
        return readings
    if planned:
        return [*readings, Reading("about the future, or conditional: nothing to test today")]
    if _INTERNAL.search(text):
        return [*readings, Reading("about internal connections: a test needs a target inside")]
    found = None
    if _CERTIFICATE.search(text) and not _OTHER_CERTIFICATE.search(text):
        if _NEGATED.search(text):
            found = Reading("a negated sentence: read it")
        elif _OPTION.search(text):
            found = Reading("certificates as an option: ask how to turn them on, then test")
        else:
            found = Reading("about the certificate of the server", Check.PQ_CERTIFICATE)
    elif _KEY_EXCHANGE.search(text):
        found = _key_exchange(text)
    return [*readings, found or Reading(NO_RULE)]


def draft(documents: Iterable[tuple[Document, str]], today: date | None = None) -> Drafts:
    """``documents``: each with the SHA-256 of its file. A sentence counts once."""
    result = Drafts()
    seen: set[str] = set()
    for document, sha256 in documents:
        result.documents.append((document.name, sha256))
        for statement in document.statements:
            result.sentences += 1
            if statement.text in seen:
                continue
            seen.add(statement.text)
            source = f"{document.name}, {statement.place}"
            for reading in interpret(statement.text, today):
                result.items.append(Draft(statement.text, source, reading))
    return result


# --- the file --------------------------------------------------------------------


def _string(text: str) -> str:
    """A TOML string. JSON escapes the same way, except that it leaves DEL alone."""
    return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")


def _comment(text: str) -> str:
    return "# " + " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", text).split())


def _claim(item: Draft, claim_id: str, target: str | None) -> list[str]:
    r = item.reading
    quote = item.quote
    if len(quote) > MAX_QUOTE:
        quote = quote[:MAX_QUOTE] + " [...]"
    lines = [_comment(r.note), "[[claim]]"]
    lines += [f"id = {_string(claim_id)}", f"says = {_string(quote)}"]
    lines += [f"source = {_string(item.source)}"]
    if r.check is None:
        return lines
    test = [f"target = {_string(target or 'HOST:PORT')}"]
    if r.protocol != "tls":
        test.append(f"protocol = {_string(r.protocol)}")
    test.append(f"check = {_string(r.check.value)}")
    if r.algorithms:
        test.append(f"algorithms = [{', '.join(map(_string, r.algorithms))}]")
    if r.minimum:
        test.append(f"minimum = {_string(r.minimum.value)}")
    # An SSH server is never at the address of a TLS server.
    ready = target is not None and r.protocol == "tls"
    return [*lines, *(test if ready else [f"# {t}" for t in test])]


def to_toml(drafts: Drafts, name: str, target: str | None) -> str:
    head = [
        "# Drafted from documents by fixed rules, which do not understand what they read.",
        "# Compare every check with its quote: wrong ones prove or refute something that the",
        "# vendor did not say. Delete what is not about this server. Then remove this line:",
        "draft = true",
        "version = 1",
        f"name = {_string(name)}",
    ]
    for file, sha256 in drafts.documents:
        head += ["", "[[document]]", f"name = {_string(file)}", f"sha256 = {_string(sha256)}"]
    counts: dict[str, int] = {}
    blocks = []
    for item in drafts.claims:
        kind = item.reading.check.value if item.reading.check else "statement"
        counts[kind] = counts.get(kind, 0) + 1
        blocks += ["", *_claim(item, f"{kind}-{counts[kind]}", target)]
    if drafts.unmatched:
        blocks += ["", "# No rule fits these sentences. Read them: a claim may be among them."]
        blocks += [_comment(f"- {i.source}: {i.quote}") for i in drafts.unmatched]
    return "\n".join([*head, *blocks]) + "\n"
