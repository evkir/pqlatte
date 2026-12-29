# Architecture

PQLatte runs test packs against targets you are authorized to test and turns what
they saw into verdicts that never claim more than the evidence shows.

```
targets ─► scope ─► packs ─► engines ─► evidence ─► findings ─► verdict engine ─► reports
```

## What happens in a scan

1. **Command line** (`src/pqlatte/cli.py`) loads the installed packs and the scope
   file.
2. **Plan** (`plan_scan` in `src/pqlatte/scan.py`): every target and pack is checked
   against the scope. If one target is refused, the scan stops before the first
   connection.
3. **Run** (`run_scan`): packs run one after the other. A pack asks the rate limiter
   before each connection, and the audit log gets a line before and after each run.
4. **Results**: a pack yields findings, evidence and vulnerabilities. If it raises an
   exception, that becomes the run's error and the scan goes on.
5. **Verdict engine** (`src/pqlatte/engine.py`) combines the findings of one target
   into a range over all clients.
6. **Report** (`src/pqlatte/report.py`): one model, written as text, JSON, SARIF, CBOM
   or HTML. `pqlatte report` turns a saved JSON report into the other formats.

## Parts

| Part | Files | Task |
|---|---|---|
| Scope, limits, audit | `src/pqlatte/scope.py`, `src/pqlatte/limits.py`, `src/pqlatte/audit.py` | who may be tested, how fast, and a record of it |
| Discovery | `src/pqlatte/discovery.py` | which TLS and SSH servers the scope covers |
| Pack API | `src/pqlatte/packs.py` | what a pack is and how it is found; see [The pack API](pack-api.md) for what it promises |
| Built-in packs | `src/pqlatte/builtin_packs/` | the tests; see [Packs](../methodology/packs.md) |
| Engines | `src/pqlatte/engines/` | external programs that do the protocol work: OpenSSL, OpenSSH, tlsfuzzer, harnesses |
| Documents | `src/pqlatte/documents.py`, `src/pqlatte/drafts.py` | the text of a vendor's documents with its place, and the rules that draft claims from it |
| Claims | `src/pqlatte/claims.py`, `src/pqlatte/claim_checks.py` | the claims file, and the rules that judge it from what the packs saw |
| Signatures | `src/pqlatte/signing.py`, `src/pqlatte/recheck.py` | sign a report, and derive its verdicts again when it is verified |
| File formats | `src/pqlatte/formats.py`, `src/pqlatte/schemas.py`, `src/pqlatte/evidence_data.py` | the version of the JSON files, their published schemas, and what the packs put into their evidence; see [Report format](../methodology/report-format.md) |
| Evidence model | `src/pqlatte/evidence.py`, `src/pqlatte/verdict.py`, `src/pqlatte/vuln.py` | what may be claimed; see [Evidence and verdicts](evidence-and-verdicts.md) |
| Protocol logic | `src/pqlatte/tls.py`, `src/pqlatte/ssh.py`, `src/pqlatte/pki.py`, `src/pqlatte/keyshare.py` | reads results; no input or output of its own |
| Library checks | `src/pqlatte/rejection.py`, `src/pqlatte/wycheproof.py`, `src/pqlatte/mldsa.py`, `src/pqlatte/slhdsa.py` | the checks behind the library packs |
| Adapters | `src/pqlatte/adapters/` | connect OpenSSL and liboqs, each in a process of its own |
| Server process | `src/pqlatte/server_process.py` | which library file the server at an address has loaded |

## Decisions

**Packs are plugins.** The built-in packs use the same `pqlatte.packs` entry point as
yours. A pack that cannot be loaded is listed as an error and does not stop the others.

**Engines are existing tools.** PQLatte has no TLS or SSH stack of its own. A
handshake made by OpenSSL is one that a real client could make. The price is that
PQLatte can only offer what the engine can offer.

**Libraries run in another process.** A library under test sits behind a
[harness](writing-a-harness.md), so a crash or a hang there is an error in the report
and nothing more. The core does not depend on liboqs, and any language works.

**No pack is trusted to stay in scope.** `run_scan` checks the scope, not the pack.
Two things rely on the pack: the rate limit on `ctx.before_connection()`, and connecting
only to the addresses that were checked on `ctx.engine()`.

**Claims add no measurements.** `pqlatte claims check` runs the same packs through the same
`run_scan`. A rule only reads their evidence, so a claim can never be confirmed by something
a scan would not show.

**A signature is not taken for proof.** Whoever can sign can also change a verdict first, so
`pqlatte verify` checks both the signature and that the verdicts follow from the evidence.

**No score.** A number from 0 to 100 would hide which client got what, and nobody could
check it against the evidence.

## Differences from the original specification

PQLatte began as a specification under the working name Q-Strike. The code differs
from it in these points:

| Specification | Code | Why |
|---|---|---|
| packages `core/`, `modules/`, `reporting/` | flat modules, tests as packs in `src/pqlatte/builtin_packs/` | third parties can add a pack the way the built-in ones are added |
| three levels: absent, supported, verified | four levels and `inconclusive` | "selected in a handshake" and "the implementation is sound" are different claims |
| TLS through Python's `ssl` and oqs-provider | `openssl` 3.5 or newer as a program | OpenSSL has ML-KEM built in since 3.5; `s_client` can set the key shares |
| discovery of services and dependencies | services inside the scope: `src/pqlatte/discovery.py`. Dependencies: not built | |
| configuration in TOML | only the scope file and the claims file | the rest are command line options |
| error handling and serialization tests of libraries | only what the vectors cover | |
