# Score in the securagen lab

**Measured on 2026-12-24** with PQLatte after 0.2.0 and `s_client` 3.5.10.

[pqc-tls-benchmark-dataset](https://github.com/securagenai/pqc-tls-benchmark-dataset) is a
lab by securagen for testing scanners: servers with known answers and a self-check that
scores any tool. We had no part in it. Version 2.0.0 has 16 scored servers and asks nine
accuracy questions about each (144 answers) and three about what certain clients get (48).

**Result.** The first run gave 142 right and 2 wrong answers of 144. Both wrong ones were a
bug in PQLatte. With the bug fixed, it gives 144 of 144.

| PQLatte | Correct | Wrong | No answer |
|---|---|---|---|
| 0.2.0 as released, built-in packs | 63 | 2 | 79 |
| fixed on the calibration servers, first run on the scored ones | **142** | **2** | 0 |
| after fixing what that run found | 144 | 0 | 0 |

Only the second row is a blind test. The third says that the bug is gone, not that PQLatte
would do as well on servers it has not seen.

This is the lab's self-check on our own run. It is not a certification and not a result
published by securagen.

## Does this put PQLatte ahead?

No, not on accuracy. On the four questions of the lab's first version, securagen
[published](https://github.com/securagenai/pqc-tls-benchmark-dataset/blob/main/docs/results_overview.md)
48 of 48 for sslscan 2.2.3 and 2.2.4 and for SSLyze 7.0.0. Our blind run has 44 of 44 on
these questions; the twelfth server is not part of version 2. For version 2, no scanner
results were published on the day we measured. We did not run other scanners ourselves.

## What a given client gets

Three questions are about two exact client offers: a browser-like one (P1) and one that
prefers the hybrid but sends only an X25519 key (P3). A list of supported groups does not
answer them. PQLatte makes one handshake per client; the offers are a
[pack of 30 lines](../../examples/securagen-lab/securagen_clients.py).

All 48 answers equal the lab's, in the blind run too. The self-check confirms 16 of them,
those about the retry. It lists the other 32 as "unlinked" for every tool that sends an
answers file: it cannot see that an answer comes from a connection with P1's offer. So we
recorded P1's 16 connections with tshark. In each one the ClientHello has P1's groups and
key shares, and the group, the retry or the alert on the wire is what PQLatte reported.

The built-in `chrome-158` profile is close to P1 but also offers P-384. On calibration
server CAL-02 the two get different groups: Chrome secp384r1, P1 the hybrid.

## What it found in PQLatte

On the calibration servers, before the blind run:

- **A server limited to TLS 1.2 was `inconclusive`**, although it cannot do ML-KEM. Now it
  is `absent`. The same happened with nginx 1.13 and OpenSSL 1.1.0.
- **Nothing listed the groups a server accepts.** One probe offered all post-quantum groups
  and stopped at the first one. This caused most of the 79 missing answers.
- **FFDHE was reported as a group called "DH"**, which the summary of classical
  cryptography left out.

In the blind run:

- **`tls-inventory` said "TLS 1.3: refused"** for two servers that take only
  SecP384r1MLKEM1024 or only MLKEM1024. It asked for suites with the default groups of
  `s_client`, which have neither. `tls-x509` got no certificate from them for the same
  reason.

## How it was measured

The [script](../../examples/securagen-lab/answers.py) that turns a report into answers was
written against the four calibration servers and committed before the first scan of a scored
one. It has not changed since. Files with the lab's answers were not opened before that. The
design document was read with the rows of the scored servers filtered out.

Two scans in a row gave identical answers, before and after the fix. The first row of the
table uses the same script with the closest built-in clients.

The lab's image was built with the lab's own script from its pinned sources, because the
published image could not be downloaded where we measured. The lab was at commit
`538ea7a`.

## Repeat it

Start the lab, from a clone of its repository:

```bash
make lab-up LAB_IMAGE=ghcr.io/securagenai/pqc-tls-lab:2.0.0
```

It prints a name and an address for each server. Put them into `/etc/hosts`. Then, from a
clone of PQLatte:

```bash
uv pip install -e examples/securagen-lab
pqlatte scan $(grep -oE '(kx|pv|rt)[0-9a-z]+\.lab\.test' /etc/hosts) \
  -p tls-inventory -p securagen-clients \
  -s examples/securagen-lab/scope.toml -f json > report.json
python examples/securagen-lab/answers.py report.json > answers.json
```

And in the lab's repository, with the path to that file:

```bash
make selfcheck TRUTH=v2 INPUT=answers.json OUT=report
```
