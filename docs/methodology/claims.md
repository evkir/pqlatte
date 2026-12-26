# Vendor claims

"Supports PQC" can mean a planned release, an option that is off, or a handshake that
every client gets. `pqlatte claims check` takes a file of such statements, tests each one
and says which are true of the server in front of you. No language model takes part: a
verdict comes from a fixed rule, and the evidence is in the report.

## The file

You write down what the vendor said, where to test it, and which check would show it
wrong. [`examples/claims.toml`](../../examples/claims.toml) has every field and check.

```toml
version = 1
name = "ACME gateway, vendor's answers of 2026-12-20"

[[claim]]
id = "hybrid-by-default"
says = "Hybrid post-quantum key exchange is on by default."
target = "gateway.example.com:443"
check = "pq-by-default"
```

If the vendor sent documents, `pqlatte claims draft` [writes a first version](#drafting-the-file-from-documents).

| `check` | Confirmed if | Also needs | Protocol |
|---|---|---|---|
| `pq-by-default` | every replayed client gets a post-quantum key exchange | `clients`, optional | TLS, SSH |
| `pq-only` | no classical key exchange is accepted, TLS 1.2 and older included | | TLS, SSH |
| `accepts` | the server accepts each named group or key exchange | `algorithms` | TLS, SSH |
| `min-version` | nothing older than this version is accepted | `minimum` | TLS |
| `pq-certificate` | a client that offers ML-DSA gets a certificate with an ML-DSA key | | TLS |
| `library-correct` | the ML-KEM in the library that the server has loaded passes its tests | run on the server | TLS |

A target can be a server that [starts without TLS](scanning.md#servers-that-start-without-tls),
such as `smtp://mail.example.com`. SSH claims say `protocol = "ssh"`. `pqlatte claims list` shows the [pack](packs.md)
behind each check.

A claim without a `check` is `not-testable`. Keep such claims in the file: the report then
shows what nobody tested.

The file grants nothing. Targets have to be in the [scope](scanning.md#scope), and if one
is not, nothing is tested. The file cannot name a program to run either, because it may
come from somebody else: `harness:` targets are refused.

## Drafting the file from documents

`pqlatte claims draft` reads the vendor's documents and writes a claims file for you to
correct:

<!-- run: exit 0 -->
```console
$ pqlatte claims draft examples/vendor-statement.md --target gateway.example.com:443
...
draft = true
...
# says that clients get it
[[claim]]
id = "pq-by-default-1"
says = "Hybrid post-quantum key exchange (X25519MLKEM768) is enabled by default for all customers."
source = "vendor-statement.md, line 3"
target = "gateway.example.com:443"
check = "pq-by-default"
...
# the quote names ML-KEM, not the hybrid group: the usual one is assumed
...
# about the future, or conditional: nothing to test today
[[claim]]
id = "statement-1"
says = "We plan to introduce ML-DSA certificates in 2028."
source = "vendor-statement.md, line 6"

# No rule fits these sentences. Read them: a claim may be among them.
# - vendor-statement.md, line 1: ACME gateway: post-quantum statement (made up)
# - vendor-statement.md, line 6: Our post-quantum programme is led by the security team.
```

It reads text, Markdown, HTML, CSV, Word, PowerPoint, Excel, OpenDocument text and PDF, the
last with `pdftotext` from the package `poppler-utils`. The file goes to standard output or,
with `-o`, into a new file. Each claim is a sentence of the document, with its page, slide,
cell or line; the file also has the SHA-256 of every document. Nothing is sent anywhere, and
no language model takes part, so the same documents give the same draft.

The rules look for words. They do not understand the text:

- **Review every check.** `claims check` refuses the file while it says `draft = true`. On
  21 public documentation pages that had no part in writing the rules, the first run suggested
  12 checks, and we agreed with 5. Manuals and tables mislead the rules more than a vendor's
  written answers do.
- **Claims are missed** if they are worded in a way that no rule knows. Sentences about
  post-quantum cryptography that no rule fits stand at the end as comments. A claim that
  names neither that nor a TLS version, such as "we use the latest encryption", is not shown.
- English only. A bare "yes" next to a question, text in pictures and scanned pages are not
  read. Pages of a PDF without text are listed, with exit code 5.
- Sentences longer than 400 characters are not interpreted, and code blocks are skipped.
- Checks for SSH stay comments, because `--target` names a TLS server. Without `--target`
  all checks do.

| Exit | Meaning |
|---|---|
| 0 | a draft was written |
| 2 | bad arguments, or a document that cannot be read; nothing is written |
| 5 | a draft was written, but no claim was found or some pages have no text |

## The verdict

| Verdict | Meaning |
|---|---|
| `confirmed` | everything the check looks at was seen, and nothing was left unclear |
| `refuted` | a counterexample was seen, for instance a client that got X25519 |
| `inconclusive` | neither. A timeout is never a refutation, and never a pass |
| `not-testable` | the claim names no check |

The lab's servers with claims about them, some of them false:

<!-- run: lab, exit 3 -->
```console
$ pqlatte claims check lab/claims.toml -s lab/scope.toml
hybrid-by-default	confirmed	127.0.0.1:14433	7 of 7 clients got a post-quantum key exchange (X25519MLKEM768: chrome-158, firefox-162, go-1.24, go-1.26, go-1.26.12, openssl-3.5, java-25.0.5)
hybrid-everywhere	refuted	127.0.0.1:14433	1 of 2 clients did not get a post-quantum key exchange (X25519: classical-first)
no-classical-fallback	refuted	127.0.0.1:14433	TLS 1.3 accepts X25519
cnsa-only	confirmed	127.0.0.1:14439	TLS 1.3 accepts only SecP384r1MLKEM1024, MLKEM1024; older versions are refused
ml-kem-1024	refuted	127.0.0.1:14433	not accepted: SecP384r1MLKEM1024; the server accepts X25519MLKEM768, X25519
modern-tls	refuted	127.0.0.1:14454	accepted: SSL 3.0, TLS 1.0, TLS 1.1
ml-dsa-certificate	confirmed	127.0.0.1:14452	a client that offers ML-DSA gets ML-DSA-65, signed ML-DSA-87
sound-library	refuted	127.0.0.1:14462	ML-KEM-768: 2 of 201 Wycheproof vectors failed (tcId 200, 201); ... implicit rejection broken
ssh-hybrid	refuted	127.0.0.1:12223	1 of 2 clients did not get a post-quantum key exchange (curve25519-sha256: sntrup-first)
ssh-port-is-tls	inconclusive	127.0.0.1:12221	SSL 3.0: not checked (wrong version number); ...
trained-staff	not-testable	-	no check named: ask for documents
```

The first three lines are one server. It has hybrid key exchange, all seven clients get
it, and it still accepts X25519. Which of these the vendor meant is worth asking.

| Exit | Meaning |
|---|---|
| 0 | nothing was refuted, and every claim with a check was decided |
| 2 | bad file or arguments, a target is not authorized, or a pack failed |
| 3 | a claim was refuted |
| 5 | a claim is inconclusive |

They are checked in the order 2, 3, 5.

## The report

```bash
pqlatte claims check claims.toml -s scope.toml -f json -o claims.json
pqlatte claims report claims.json -o claims.html
```

Both hold the vendor's words, the verdict, each handshake behind it, what the check leaves
out, a `pqlatte scan` command that repeats it, and the hashes of the claims file and the
scope. Whoever has an unsigned report can change it:
[sign](signing.md) the JSON file if it goes to somebody else.

## What it does not do

- You choose the check, also after `claims draft`, and a wrong choice gives a right answer
  to another question.
- A verdict is about one address on one day. A vendor's demo system can differ from what
  you get.
- `pq-only` and `min-version` cover what the engine can offer. An OpenSSL without SSL 3.0
  leaves these claims `inconclusive`; the [lab's build](scanning.md#engines) has it.
- `accepts` for SSH rests on the list the server sends, not on a key exchange with each.
- "Quantum-safe" as such, FIPS 140 validation, roadmaps and staff training cannot be
  tested here.

## The questions of ASD, NSA and CISA

[Post-quantum questions to ask your vendors](https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors)
has 31 questions. Most ask for plans, inventories and contracts. By our reading, which is
not theirs, the checks help to verify answers to these:

| Question | Subject | Checks |
|---|---|---|
| 13 | stronger settings that customers can choose today | `min-version`, `accepts` |
| 17 | hybrid modes and the way to PQC only | `pq-by-default`, `pq-only` |
| 20 | which PQC algorithms | `accepts`, `pq-certificate` |
| 21, 22 | is the implementation ready, how are libraries validated | `library-correct`, for ML-KEM in OpenSSL only |
| 24 | how customers enable PQC | `pq-by-default`, before and after |
| 28 | how old cryptography is retired | `min-version`, `pq-only` |
