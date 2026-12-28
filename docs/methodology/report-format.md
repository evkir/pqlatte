# Report format

For programs that read the JSON files of PQLatte. Four commands write one with
`--format json`, and each has a published [JSON Schema](https://json-schema.org/) (2020-12):

| Written by | Schema |
|---|---|
| `pqlatte scan` | [`scan-1.schema.json`](../../src/pqlatte/data/schema/scan-1.schema.json) |
| `pqlatte claims check` | [`claims-1.schema.json`](../../src/pqlatte/data/schema/claims-1.schema.json) |
| `pqlatte discover` | [`discover-1.schema.json`](../../src/pqlatte/data/schema/discover-1.schema.json) |
| `pqlatte bench` | [`bench-1.schema.json`](../../src/pqlatte/data/schema/bench-1.schema.json) |
| the packs, inside a scan | [`evidence-1.schema.json`](../../src/pqlatte/data/schema/evidence-1.schema.json), see [Evidence data](#evidence-data) |

The installed version prints its own, without a network:

```bash
pqlatte schema scan
```

SARIF and CycloneDX files follow the schemas of those standards. The text and HTML formats
are for people and can change in any release.

## Read a report

1. **Look at `schema_version` first** and stop if you do not know it. PQLatte does the same.
2. **Validate the file.** The schema has more than names and types: it refuses a `verified`
   without a handshake and a passed test, a `negotiated` without a handshake, a
   vulnerability without a failed check, and a run that has both a result and an error.
3. **Do not read `inconclusive`, an `error` or `complete: false` as a pass.** They say that
   something is not known.
4. **Take facts from `data`, not from `summary` or `reason`.** Those are sentences for
   people.

With Python's `jsonschema`:

```python
import json
import subprocess

import jsonschema

schema = json.loads(subprocess.check_output(["pqlatte", "schema", "scan"]))
report = json.load(open("scan.json"))
jsonschema.validate(report, schema)
for run in report["runs"]:
    if run["verdict"]:
        print(run["target"], run["pack"], run["verdict"]["floor"])
```

[`examples/reports/`](../../examples/reports/) has genuine and forged reports to test your
reader with, see [Examples](../../examples/README.md#reports).

## What the schema cannot say

These rules compare values, which JSON Schema cannot do. PQLatte checks the first when it
opens a file, the others with [`pqlatte verify`](signing.md#verify):

- the target of a finding and of a vulnerability is the target of its run
- `floor`, `ceiling`, `complete` and `per_peer` follow from the findings
- the verdict on a client follows from its handshake, and the outcome of a test from its
  numbers, for the built-in packs
- `classical` follows from the evidence of all runs
- the verdict on a claim follows from the scan in the same file

A file that keeps all the rules can still hold evidence that somebody made up. A
[signature](signing.md) says who answers for it, and only another scan shows whether it is
true.

## When the version changes

`schema_version` gets a new number when a file of the new release could be refused or
misread by a program that knows the old schema: a field is added, taken out or renamed, a
list of values such as the verdicts gets a new one, or something changes its meaning. The
schema of a version that was released does not change after that, except for its
descriptions.

PQLatte reads every version since `1`, and a release with version `2` will still read `1`.

These changes do not need a new version:

- a new pack, or a new version of a pack
- new keys in the `data` of evidence
- other words in `summary`, `reason`, `title` or `limits`

**One exception, in the past.** The files of all releases since 0.1.0 carry version `1`,
and 0.2.0 added a value: evidence of the kind `library`. So 0.1.0 cannot open a report with
`tls-server-library`. Nothing else has changed since, and all of them fit the
schema that is published now.

## Evidence data

What is in the `data` of a piece of evidence is up to the pack, so the schema of the scan
lets everything pass. For the built-in packs,
[`evidence-1.schema.json`](../../src/pqlatte/data/schema/evidence-1.schema.json) says what it
is. Use it on the whole report, as a second step. It ignores packs that it does not know.

It describes one version of each pack, named in its `$defs`. Compare it with the
`pack_version` of the run: a pack that adds, renames or drops a key gets a new version.
Expect new keys. The keys most programs want:

| Pack | Where | Key |
|---|---|---|
| `tls-pq-negotiation`, `tls-server-library`, `ssh-pq-kex` | first evidence of a finding | `group` that the client got, `ok`, `hrr` |
| `tls-inventory` | checks | `suites` and `groups` that the server accepts |
| `ssh-inventory` | checks | `listed` algorithms, `host_keys` |
| `tls-x509` | checks | `chain`, with `key`, `signature` and `not_after` of each certificate |
| `mlkem-implicit-rejection` | checks | `accepted`, `wrong` and `refused` byte positions |
| `mlkem-wycheproof`, `mldsa-wycheproof`, `slhdsa-checks` | checks | the numbers (`tcId`) of the vectors that failed |
| `tls-client-rejection`, `ssh-client-rejection` | checks | `control`, and `results` for each changed byte |
| `tls-key-share-checks` | checks | `reactions` to each malformed key share |
