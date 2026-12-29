# Comparison with other tools

**As of 2026-12-27 for pqassay, 2026-12-26 for pqprobe, KEMtrail, kemprobe, pqscan, kvant,
pqc-readiness, pq-doctor, qryx, Qertain and quantum-vendor-check. The others were read on
2026-12-23 or 2026-12-24 and had no newer release on 2026-12-26.** For the section
[Report files](#report-files), pq-doctor 0.62.1, QU.I.R.K. 5.34.1 and the pages linked there
were read on 2026-12-28.
Read from each project's own pages, linked below, and for the tools marked with ¹ from
parts of their published source code as well. We did not run the other tools. "Not mentioned" and "not seen" mean just that: what we read does not say so.
Corrections are welcome as [issues](https://github.com/evkir/pqlatte/issues).

## Servers

| | TLS | SSH | Several client offers | Limits on what may be scanned |
|---|---|---|---|---|
| **PQLatte** | yes, STARTTLS for mail, FTP, LDAP, PostgreSQL and MySQL | key exchange made | yes, TLS and SSH, as a range | scope file required, rate limit, audit log |
| [pqprobe](https://github.com/admiralhr99/pqprobe)¹ 0.11.1 | yes, QUIC, STARTTLS for mail, FTP, PostgreSQL and RDP | key exchange made | default client plus separate probes; for SSH, OpenSSH versions derived from the server's list | not mentioned |
| [KEMtrail](https://github.com/Nextron-Labs/KEMtrail) 0.3.0 | yes, STARTTLS for mail | yes | a browser-like and a classical client | not mentioned |
| [qProbe](https://www.npmjs.com/package/@quantakrypto/qprobe) 0.12.0 | yes, STARTTLS | reads the server's lists | not mentioned | confirmation or list of own hosts required |
| [pqaudit](https://crates.io/crates/pqaudit) 0.4.0, the Rust one | yes, STARTTLS | not mentioned | says it is out of scope | not mentioned |
| [qryx](https://pkg.go.dev/github.com/TAIPANBOX/qryx) 1.3.0 | yes | reads the server's lists | not mentioned | only the exact targets given |
| [QU.I.R.K.](https://pypi.org/project/quirk-scanner/) 5.33.0 | yes | yes, with ssh-audit | not mentioned | optional list of allowed targets |
| [pqscan](https://pypi.org/project/pqscan/)¹ 0.10.2 | yes, STARTTLS for mail, FTP, LDAP and PostgreSQL | reads the server's lists | reports "supports post-quantum but does not use it" | asks before each scan; optional scope file; rate limit; operator and engagement in the report |
| [kvant](https://github.com/ferlosec/kvant-scanner) 0.1.0 | yes, QUIC, STARTTLS for mail, directories, databases and chat | yes, like a current client | a current client plus separate probes; reports "supported, not used" | not mentioned |
| [kemprobe](https://github.com/mhammaddiranyeng-cell/kemprobe) 0.4.1 | yes, SMTP STARTTLS | reads the server's lists | one ClientHello per group | not mentioned |

Unrelated projects share the name pqaudit. The one on [PyPI](https://pypi.org/project/pqaudit/)
(1.1.0) reads source code and configurations and also probes TLS, STARTTLS, HTTP/3 and the
lists of SSH servers.

Replaying several clients is not our idea alone. [testssl.sh](https://testssl.sh/) has
simulated clients for years, and two papers from 2026 study how post-quantum negotiation
depends on the client: [arXiv 2609.07849](https://arxiv.org/abs/2609.07849) and
[arXiv 2612.05462](https://arxiv.org/pdf/2612.05462), which tests four TLS scanners against
a lab with known answers. PQLatte's [score in that lab](securagen-lab.md) is no better than
that of sslscan 2.2.4 and SSLyze 7.0.0 on the questions they were scored on.

## Clients

A client decides as much as a server: which groups it offers, whether it falls back to
classical, and whether it checks what it is sent. We found two others that test clients. The
suite of PQ Crypta was read on 2026-12-29; we had missed it before.

| | How the client is reached | What is sent that is not honest | Falls back, retries, middleboxes |
|---|---|---|---|
| **PQLatte** | `client:<address>:<port>`, TLS 1.3 or SSH 2.0 server of our own | an ML-KEM ciphertext of the right length whose `c2` has one bit flipped: it still decrypts, so only the re-encryption check of FIPS 203 can catch it | no |
| [pqassay](https://github.com/roei10101/pqproof) 0.4.0 | your client is built from a Dockerfile and connects to its reference servers | a ciphertext one byte short, and an all-zero X25519 key | yes: classical fallback, no classical retry after a failed handshake, two middlebox personas, QUIC and gRPC |
| [PQ Crypta conformance suite](https://conformance.pqcrypta.com/) | your client connects to its public server over QUIC; 13 clients have [published results](https://pqcrypta.com/conformance/test/t-corrupt-hybrid-share/) | an ML-KEM-768 ciphertext of the right length with one bit flipped "early in the ciphertext" and an intact X25519 key | many other QUIC and HTTP/3 cases, a classical-only and a hybrid-only server |

pqassay and PQLatte ask different questions. A short ciphertext is refused for its length, an all-zero
X25519 key by the classical half of the exchange. Ours parses, decrypts and passes the
decoder, so a client only catches it by re-encrypting and comparing. pqassay's own
documentation says that an honest handshake never carries "a modified ciphertext that needs
implicit rejection" and offers it as a known-answer test against the code instead, which
needs the library.

PQ Crypta asks nearly the same question as PQLatte, so **the idea is not ours alone**, though an
earlier version of this page suggested it. The differences we can see: its test runs over QUIC, ours over
TLS on TCP and over SSH. It flips one bit near the start; we flip eight bits of `c2`, one per
handshake, up to the last bytes. The place matters: the wolfSSL build with
[CVE-2026-10097](https://osv.dev/vulnerability/CVE-2026-10097) compared all of an ML-KEM-1024
ciphertext but its last 32 bytes, and accepted 2 of our 8. A client that times out passes its test, and
its page shows no honest handshake beside it; PQLatte calls a silent client `unclear`. In
return, it covers QUIC clients, which PQLatte cannot test.

## Libraries

| | ML-KEM | ML-DSA | SLH-DSA | Implicit rejection | Timing |
|---|---|---|---|---|---|
| **PQLatte** | yes | yes | yes | exact key, at every byte of the ciphertext | no |
| [pq-verify](https://pypi.org/project/pq-verify/)¹ 2.24.0 | NIST ACVP, Wycheproof, random cases | NIST ACVP, Wycheproof | NIST ACVP | exact key, one bit flipped at a random place per case | yes, constant-time audit |
| [acvp-assay](https://pypi.org/project/acvp-assay/)¹ 0.25.1 | NIST ACVP | NIST ACVP | NIST ACVP | what ACVP covers | not mentioned |
| [Crucible](https://github.com/symbolicsoft/crucible) | 78 tests | 51 tests | not mentioned | 4 decapsulation tests cover it; whether they ask for the exact key was not read | 2 tests on whether ML-DSA signing is deterministic |
| [Sieve](https://www.npmjs.com/package/@quantakrypto/sieve) 0.12.0 | yes | yes | yes, by self-consistency | a different key and no error; no exact value | advisory only |
| [crypto-condor](https://quarkslab.github.io/crypto-condor/latest/) 2025.09.08 | yes | yes | yes | not read | not mentioned |
| [pqc-scanner](https://pypi.org/project/pqc-scanner/) 1.3.2 | timing | timing | timing | not mentioned | yes, statistical test (TVLA) |

Crucible, Sieve and crypto-condor connect a library through a small program or wrapper,
as PQLatte does. Sieve needs NIST vectors that you download; PQLatte ships its vectors.

## A server and its library

A handshake shows what was negotiated, a library test shows whether some file computes
ML-KEM correctly. `tls-server-library` asks both about one running server:

| | Finds the library a process has loaded | Tests that file's ML-KEM | Joined with observed handshakes |
|---|---|---|---|
| **PQLatte** | yes, from the owner of the connection | yes | yes, as `verified` |
| [pq-doctor](https://crates.io/crates/pq-doctor)¹ 0.61.0 | yes, for every listening service, with a plan to fix it | asks OpenSSL whether it knows the group | not seen |
| [pqtrace](https://crates.io/crates/pqtrace-cli)¹ 0.2.0 | yes, also for containers and with eBPF | not seen | handshakes are watched, the library is named |
| [pq-verify](https://pypi.org/project/pq-verify/)¹ 2.24.0 | not seen | yes, for a file you name; OpenSSL is not among the libraries it lists | checks the bytes of one hybrid handshake that you supply |
| [pqc-readiness](https://github.com/aclater/pqc-readiness) 2.6.0 | yes, for every process, also in containers | not mentioned | what endpoints negotiated is compared with what the host is configured for |
| [pqstatus](https://pypi.org/project/pqstatus/)¹ 2026.12.21 | no: a database of products and versions | known-answer tests per release | handshakes with official images |

PQLatte does this for programs that load OpenSSL as a shared library, on Linux, on the
machine where the server runs. pq-doctor, pqtrace and pqc-readiness recognise more kinds
of programs.

## Vendor claims

`pqlatte claims check` is not the first tool for this job:

| | Reads the vendor's documents | What it measures | Result |
|---|---|---|---|
| **PQLatte** | drafts claims by fixed rules, offline; you review them and choose the checks | a handshake per real client, all versions and groups, SSH, certificates; the loaded library when run on the server | a verdict per claim, from fixed rules |
| [quantum-vendor-check](https://github.com/arghyachaks/quantum-vendor-check)¹ | yes, with an AI agent, for all 31 questions of ASD, NSA and CISA | web and mail servers, one probe per group, no completed handshake | contradictions by kind of claim, a score, a draft e-mail |
| [Qertain](https://github.com/kbpranay/qertain) | no | web hosts it discovers: a default handshake, one per hybrid group, one classical | a state per host, next to the questions it helps to answer; a hash that shows edits |
| [pq-doctor](https://crates.io/crates/pq-doctor)¹ | no | the machine it runs on, source code and the endpoints you name | an attestation signed by the operator, with a state for each of four fixed subjects such as key exchange; an assessor can countersign it |

quantum-vendor-check understands more of a document: it answers questions about plans,
inventories and staff, and finds claims in any wording, where our rules
[miss some and misread others](../methodology/claims.md#drafting-the-file-from-documents).
PQLatte needs no language model and sends the document nowhere. It tests nothing before a
person has reviewed the claims. Qertain finds web hosts by itself: it asks crt.sh unless told not to,
tries likely names and connects to port 443 unless told otherwise. `pqlatte discover` asks crt.sh only on
request, looks at every port of the scope and refuses what the scope does not cover.

## Signed results

| | Algorithms | When it is verified |
|---|---|---|
| **PQLatte** | Ed25519 and ML-DSA-65, always both | the signer's key is mandatory; verdicts are derived again from the evidence in the report |
| [pq-doctor](https://crates.io/crates/pq-doctor)¹ 0.61.0 | Ed25519, with ML-DSA-65 required for attestations and optional for reports | attestations: claims, evidence coverage, digest of the rules, expiry, assessors, policy, and on request the live target |
| [qryx](https://github.com/TAIPANBOX/qryx) | Ed25519, ECDSA or ML-DSA | in CI only with a named signer |

We did not look for signatures in the other tools' code. PQLatte uses an existing format,
in-toto statements in DSSE envelopes, and [says](../methodology/signing.md#the-format) how to
verify them with OpenSSL and `jq` alone.

## Report files

Other programs read these reports, so it matters whether their format is written down.
CBOM and SARIF have schemas of their own standards and are not compared here.

| | Schema of its own JSON | When the format changes |
|---|---|---|
| **PQLatte** | published, one per command, also for the evidence of each built-in pack | [written rule](../methodology/report-format.md#when-the-version-changes); files of an unknown version are refused |
| [pqassay](https://github.com/roei10101/pqproof) 0.4.0 | published | not read |
| [Qertain](https://github.com/kbpranay/qertain) | published | the version is in the name of the schema |
| [pqaudit](https://github.com/techwithshadab/pqaudit/blob/main/docs/API.md) on PyPI, 1.1.0 | its page says "versioned JSON schemas"; we did not look for the file | promises semantic versioning for the required fields |
| [pq-doctor](https://crates.io/crates/pq-doctor)¹ 0.62.1 | no schema file in the published crate | reports carry a version; other than 1.x is refused |
| [pqc-readiness](https://github.com/aclater/pqc-readiness) 2.6.0 | reports carry a schema version; we did not look for a file | reports of different versions are not merged |
| [pq-verify](https://pypi.org/project/pq-verify/) 2.24.0 | the report names its schema and version; we did not look for a file | not read |
| [QU.I.R.K.](https://github.com/0xD1g5/QU.I.R.K/blob/v5.34.1/docs/intelligence-schema.md) 5.34.1 | described in words | the file has the version of the program |

A published schema is nothing special, and PQLatte was late with it. The schemas of pqassay
and Qertain describe names, types and lists of values. Ours also holds the rules on verdicts, so a
`verified` without a passed test does not fit it. We did not look for sets of
[forged reports](../../examples/README.md#reports) in other projects.

## Tests of your own

Read on 2026-12-29, from the READMEs and the pages linked here. We looked for a way to add a
test without changing the tool, and for a promise that it will still work with the next version.

| | A test of your own | What is promised |
|---|---|---|
| **PQLatte** | a Python package of its own, found once it is installed | [the names it may use](../architecture/pack-api.md), from 1.0 on; nothing before |
| [pqaudit](https://github.com/techwithshadab/pqaudit/blob/main/docs/API.md) on PyPI, 1.1.0 | rules for unknown libraries as JSON files, contributed to its repository; Python API to call it | **semantic versioning for the Python API, in force today** |
| [pqscan](https://github.com/NFH26/pqscan/blob/main/CONTRIBUTING.md) 0.10.3 | a new protocol is added in its repository | nothing said about it |
| [crypto-condor](https://github.com/quarkslab/crypto-condor#changelog-and-versioning) | a harness or Python function for your implementation, not a new test | versions are dates |
| [QU.I.R.K.](https://github.com/0xD1g5/QU.I.R.K) 5.34.1, [pqprobe](https://github.com/admiralhr99/pqprobe) | not mentioned | not mentioned |

## Where PQLatte is behind

- **Depth of library tests**: pq-verify runs all of NIST's ACVP vectors, covers LMS and
  XMSS, checks for secret-dependent timing and has published findings of its own.
- **Depth of ML-KEM and ML-DSA tests**: Crucible also tests internals such as the NTT,
  compression and sampling, and ships harnesses for 19 implementations.
- **Side channels**: pqc-scanner measures timing. PQLatte does not.
- **Network checks**: pqprobe does more than our TLS and SSH packs. It covers RDP,
  QUIC, WireGuard, OpenVPN and IKEv2, checks trust in the certificate chain, tests ML-DSA certificates,
  rates the evidence behind each result, confirms refusals with a control host and
  explains how to fix what it finds.
- **Reach**: kemprobe covers industrial protocols. pq-doctor probes QUIC, IKEv2 and more, and audits
  Kubernetes clusters, containers, cloud accounts and packet captures. QU.I.R.K.,
  pq-doctor, the pqaudit on PyPI and qProbe's sibling qScan also read source code, and
  QU.I.R.K. covers cloud services and containers. kvant probes QUIC and IKEv2 and reads source
  code, keys and container images. pqscan probes IKEv2 and can ask whether a certificate was
  revoked.
- **Clients**: pqassay tests an application in both roles against OpenSSL 3.0, 3.5 and 4.1,
  Go, rustls, Java 21 and 27, BoringSSL, OpenSSH 10.2 and 8.9, Dropbear, PuTTY and libssh,
  and checks fallback, retries after a failed handshake, middleboxes, QUIC and gRPC. Our two
  client packs ask one question each.
- **The host**: pqc-readiness reads the TLS settings of server programs, observes what the
  installed clients offer, and sums up a fleet. PQLatte looks at one running TLS server at a time.
- **Standards**: pqscan maps its findings to controls of the Australian ISM and the Saudi
  NCS-2, kvant to eleven standards. PQLatte maps nothing to a standard.
- **Around the scan**: qryx shows trends, pqaudit, Qertain and kvant compare with an earlier scan, and
  QU.I.R.K. writes a migration roadmap. pqprobe and KEMtrail import the output of Nmap.
  PQLatte does none of this.
- **Around a signature**: pq-doctor's attestation has an expiry date, can be revoked and
  countersigned, and is checked against a policy file. PQLatte signs a file and no more, see above.
- **Vendor documents**: quantum-vendor-check understands them and answers all 31 questions.
  PQLatte only picks sentences by fixed rules, see above.
- **Installing**: pqprobe is one static program for Linux, macOS and Windows. PQLatte's network
  packs need a recent OpenSSL and OpenSSH, or the [container image](../methodology/container.md). pq-verify, pqc-readiness and the pqaudit on PyPI publish
  images too.
- **Maturity**: PQLatte is a beta at 0.x and new.

## What we did not see elsewhere

In the pages we read, no other tool has these:

- a verdict **range over the offers of real clients on both TLS and SSH** (seven clients on
  TLS, two OpenSSH generations on SSH), where each result is a handshake of its own and not
  derived from what the server lists,
- asking an **SSH client**, or a **TLS client over TCP**, for the **implicit rejection of
  FIPS 203** at **several places of the ciphertext, its last bytes included**. For QUIC clients
  and one place near the start, [PQ Crypta has such a test](#clients),
- a verdict on **one running server** that joins its handshakes with a test of **the very
  library file its process has loaded**,
- the **exact rejection key** demanded at **every byte** of an ML-KEM ciphertext,
- a change in **every hash value** of an SLH-DSA signature,
- a **mandatory scope file together with a rate limit and an audit log**.

That is not proof that none exists. Testing servers and libraries is not on the list:
quantakrypto offers both, as qProbe and Sieve.
