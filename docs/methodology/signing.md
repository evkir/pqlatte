# Signed reports

A signature shows who stands behind a report and that nobody changed it since. It does not
show that the report is true. `pqlatte verify` therefore also derives the verdicts again
from the evidence in the file.

## Sign

```bash
pqlatte keygen acme.key                                    # also writes acme.key.pub
pqlatte scan example.com -s scope.toml -f json -o scan.json
pqlatte sign scan.json --key acme.key --signer "ACME Pentest"
```

`keygen` asks for a passphrase, or takes it from `$PQLATTE_KEY_PASSPHRASE`. The signature is
a file of its own, `scan.json.sig`; the report is not touched. Reports in any format can be
signed, and so can the output of `pqlatte claims check`. A second person signs the same file
with a key of their own and `-o second.sig`. Existing keys and signatures are never replaced.

Give `acme.key.pub` to the reader by another way than the report, or read out the
fingerprint that `keygen`, `sign` and `verify` print. A key that comes with the report proves
nothing: whoever forges the one can forge the other.

## Verify

```bash
pqlatte verify scan.json --key acme.key.pub
```

It prints one line for the signature and one for the verdicts, for example `signed` and
`consistent`.

| Exit | Meaning |
|---|---|
| 0 | the signature is right and every verdict follows from the evidence |
| 2 | bad arguments, or a file cannot be read |
| 3 | the signature is wrong, a verdict does not follow, or the file is not a valid report: a `verified` without a passed test, for example |
| 5 | as 3 for the report, but another version of PQLatte made the report and may have had other rules |

Only JSON has the evidence. For HTML, SARIF, CBOM and text, exit code 0 means that the
signature is right, and the line says `not judged again`. Sign the JSON file and let the
reader make the page from it with `pqlatte report`.

**Judged again** are the verdict on each client from its handshake, the outcome of each test
from its numbers, the range of each target, the list of classical cryptography and every
verdict on a claim. For the packs of others only the range is. A changed verdict is found even if the signer changed it.

## What it does not prove

- **Made-up evidence is not found.** Whoever signs can invent a handshake. The report has the
  command to repeat the scan.
- **The conditions of a verdict are not all in the report.** A server that refused every
  client may have been out of order; the pack found out, and the file does not say how.
- **The time and the name are the signer's own words.** No timestamp service is involved.
- **A key cannot be revoked.** Tell your readers yourself.

## The format

`scan.json.sig` is a [DSSE](https://github.com/secure-systems-lab/dsse) envelope with an
[in-toto statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
which has the SHA-256 of the report. A signer has two keys, Ed25519 and ML-DSA-65 (FIPS 204),
and both sign the same bytes. `verify` demands both, so the report stays protected if one of
the two algorithms falls.

The key files hold PEM blocks as OpenSSL writes them, first Ed25519, then ML-DSA-65. A reader
without PQLatte needs OpenSSL 3.5 or newer and `jq`:

```bash
jq -r .payload scan.json.sig | base64 -d > payload
printf 'DSSEv1 28 application/vnd.in-toto+json %d ' "$(wc -c < payload)" | cat - payload > message
awk '/BEGIN/ {n++} {print > ("pub" n)}' acme.key.pub
for n in 1 2; do
  jq -r ".signatures[$((n-1))].sig" scan.json.sig | base64 -d > sig$n
  openssl pkeyutl -verify -pubin -inkey pub$n -rawin -in message -sigfile sig$n
done
jq -r '.subject[0].digest.sha256 + "  scan.json"' payload | sha256sum -c
```

### v1

`predicateType` is the address of this section. The predicate has `signed_at`, `tool` and,
if one was given, `signer`.
