# PQLatte

**Offensive post-quantum cryptography verification framework.**
A framework for security researchers and auditors: test packs, engines and
evidence-backed verdicts, so that "we support ML-KEM" becomes a claim you can
prove or disprove on the wire and in the code.

> Status: **beta (0.9)**. Its verdicts are checked against a [lab with known answers](https://github.com/evkir/pqlatte/blob/main/lab/README.md)
> on every change, and the [Limitations](https://github.com/evkir/pqlatte/blob/main/docs/methodology/limitations.md) say
> what a result does not mean. Interfaces may still change between 0.x releases, see the
> [Changelog](https://github.com/evkir/pqlatte/blob/main/CHANGELOG.md).

**[Documentation](https://github.com/evkir/pqlatte/blob/main/docs/README.md)** · [Packs](https://github.com/evkir/pqlatte/blob/main/docs/methodology/packs.md) ·
[Writing a pack](https://github.com/evkir/pqlatte/blob/main/docs/architecture/writing-a-pack.md) ·
[Comparison with other tools](https://github.com/evkir/pqlatte/blob/main/docs/research/comparison.md) · [Examples](https://github.com/evkir/pqlatte/blob/main/examples/README.md)

Background research: [Supported, Not Negotiated](https://maseclab.com/research/supported-not-negotiated/) and
[One Flipped Bit](https://maseclab.com/research/mlkem-client-rejection/), where thirteen client families get a
changed ML-KEM ciphertext.

## Why

Most PQC tooling answers *"is post-quantum offered?"*. That is the wrong question.
A server can list `X25519MLKEM768` and still fall back to classical key exchange
for every client whose offer does not match its configuration, or ship an ML-KEM
implementation that leaks its secret key. PQLatte asks two harder questions:

1. **Was PQ actually negotiated** for each realistic client profile?
2. **Does the implementation behind it hold up** under known attack classes?

## Verdicts

Every finding is one target, seen by one peer profile, with evidence attached.
The model refuses claims stronger than the evidence.

| Verdict | Meaning | Minimum evidence |
|---|---|---|
| `absent` | Peer offered PQ, target never accepted it | any |
| `supported` | Target accepts PQ only when it is the sole option | any |
| `negotiated` | Target selects PQ under a realistic peer offer | handshake transcript or selected group |
| `verified` | Negotiated, and implementation checks passed | wire proof + KAT / differential / rejection test |
| `inconclusive` | No claim possible | a stated reason |

Across peer profiles a target is reported as a range: **floor** (what every
observed client got), **ceiling** (what the best client got) and whether the
run was **complete**.

The rules behind this are in [Evidence and verdicts](https://github.com/evkir/pqlatte/blob/main/docs/architecture/evidence-and-verdicts.md).
A library you tested yourself is not proof of what a server runs, so only one pack reports
`verified`: `tls-server-library` runs on the server and tests the file its process has
loaded.

## Install

Python 3.12 or newer:

```bash
uv tool install pqlatte     # or: pipx install pqlatte
pqlatte packs list
```

The examples below use files from the repository, so run those from a clone of it.

TLS packs need OpenSSL 3.5 or newer and SSH packs OpenSSH 9.9 or newer; see
[Engines](https://github.com/evkir/pqlatte/blob/main/docs/methodology/scanning.md#engines).
Ubuntu 24.04, for example, has older ones. The
[container image](https://github.com/evkir/pqlatte/blob/main/docs/methodology/container.md)
(x86-64 and Arm) brings both, and all else the packs need:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/evkir/pqlatte:0.9.0 scan example.com -s scope.toml
```

## Use

A network target is tested only if a scope file authorizes it. Copy
[`examples/scope.toml`](https://github.com/evkir/pqlatte/blob/main/examples/scope.toml), change every value, and ask before you scan:

```bash
export PQLATTE_SCOPE=scope.toml
pqlatte scope check example.com 10.0.0.5:8443    # connects to no target
pqlatte scan example.com -p tls-pq-negotiation --fail-under negotiated
pqlatte scan example.com -f json -o scan.json
pqlatte discover -f json -o found.json           # what the scope covers and speaks TLS or SSH
pqlatte scan --found found.json
pqlatte scan smtp://mail.example.com             # STARTTLS: also imap, pop3, ftp, ldap, postgres, mysql
pqlatte report scan.json -o report.html          # or -f sarif, cbom, text
pqlatte sign scan.json --key my.key              # my.key: from pqlatte keygen my.key
pqlatte verify scan.json --key my.key.pub
pqlatte schema scan                              # the JSON Schema of scan.json
```

A signature is Ed25519 and ML-DSA-65 together. `verify` also derives the verdicts again from
the evidence, see [Signed reports](https://github.com/evkir/pqlatte/blob/main/docs/methodology/signing.md).

A server that supports ML-KEM and does not always use it looks like this:

<!-- run: lab, exit 0 -->
```console
$ pqlatte scan 127.0.0.1:14433 -p tls-pq-negotiation --peer chrome-158 --peer classical-first -s lab/scope.toml
127.0.0.1:14433	tls-pq-negotiation	supported..negotiated	chrome-158=negotiated,classical-first=supported
127.0.0.1:14433	classical	ECC	key exchange: X25519
```

What a vendor says can be tested claim by claim. You write the claims into a file, or let
`pqlatte claims draft` pick them from the vendor's documents, and name a check for each; the answer is `confirmed`, `refuted`, `inconclusive` or
`not-testable`, with the handshakes behind it. See [Vendor claims](https://github.com/evkir/pqlatte/blob/main/docs/methodology/claims.md):

```bash
pqlatte claims draft answers.pdf --target gateway.example.com:443 -o claims.toml
pqlatte claims check claims.toml -s scope.toml -f html -o claims.html  # after your review
```

A library is tested through a [harness](https://github.com/evkir/pqlatte/blob/main/docs/architecture/writing-a-harness.md), a small
program in any language. No scope and no network are needed:

<!-- run: exit 0 -->
```console
$ pqlatte scan "sig-harness:python examples/harness/pyca_harness.py sig" -p mldsa-wycheproof --peer 65
sig-harness:python examples/harness/pyca_harness.py sig	mldsa-wycheproof	passed	ML-DSA-65: all 210 verification vectors passed; signing not checked (unsupported by the harness)
```

| Exit | Meaning |
|---|---|
| 0 | the scan ran and met the threshold, if one was given |
| 2 | bad arguments, a target is not authorized, or a pack failed |
| 3 | a target is below `--fail-under`, or some client was inconclusive |
| 4 | a vulnerability was proven |
| 5 | a target could not be assessed |

[Scanning](https://github.com/evkir/pqlatte/blob/main/docs/methodology/scanning.md) explains scope files, output, formats and CI.
`pqlatte bench` measures the speed of libraries, see
[Benchmarks](https://github.com/evkir/pqlatte/blob/main/docs/methodology/benchmarks.md).

## Built-in packs

| Pack | Target | Question |
|---|---|---|
| `tls-pq-negotiation` | TLS server | Do Chrome, Firefox, Go, OpenSSL and Java get ML-KEM by default, or is it only supported? |
| `tls-key-share-checks` | TLS server, only with `-p` | Are malformed hybrid key shares refused? |
| `tls-server-library` | TLS server on this machine, only with `-p` | Does the OpenSSL that this very process has loaded compute ML-KEM correctly? |
| `tls-client-rejection` | TLS client, only with `-p` | Does the client reject an ML-KEM ciphertext that cannot re-encrypt to itself? |
| `tls-x509` | TLS server | Which certificates do RSA, ECC and ML-DSA clients get, and is any weak? |
| `tls-inventory` | TLS server | Which versions, cipher suites and TLS 1.3 groups are accepted? |
| `ssh-client-rejection` | SSH client, only with `-p` | Does the client reject an ML-KEM ciphertext that cannot re-encrypt to itself? |
| `ssh-pq-kex` | SSH server | Do newer and older OpenSSH clients both get a post-quantum key exchange? |
| `ssh-inventory` | SSH server | Which key exchanges, host keys, ciphers and MACs are offered? |
| `mlkem-implicit-rejection` | KEM library | Does a change in any ciphertext byte give the exact rejection key? |
| `mlkem-wycheproof` | KEM library | Does it pass the Wycheproof vectors? |
| `mldsa-wycheproof` | signature library | Does it accept every valid and refuse every invalid ML-DSA signature? |
| `slhdsa-checks` | signature library | Does it pass NIST's vectors and check every hash value of an SLH-DSA signature? |

What each one calls a vulnerability and what it does not check is in
[Packs](https://github.com/evkir/pqlatte/blob/main/docs/methodology/packs.md). They find
[published bugs](https://github.com/evkir/pqlatte/blob/main/docs/research/reproduced-bugs.md) in OpenSSL, wolfSSL, pqc_kyber and
RustCrypto's ml-dsa. They have not found a new one so far.

## Ground-truth lab

`lab/` holds Docker targets with known correct answers, including the
supported-but-not-negotiated case and CVE-2026-2673 (OpenSSL 3.5.5 vs 3.5.10).
CI verifies PQLatte's verdicts against them. See [lab/README.md](https://github.com/evkir/pqlatte/blob/main/lab/README.md).

## Development

```bash
git clone https://github.com/evkir/pqlatte && cd pqlatte
uv venv && . .venv/bin/activate
uv pip install -e ".[dev]"
git config core.hooksPath .githooks   # commit gate: ruff, mypy, pytest
```

The [architecture overview](https://github.com/evkir/pqlatte/blob/main/docs/architecture/overview.md) is the place to start. New
tests go into [packs](https://github.com/evkir/pqlatte/blob/main/docs/architecture/writing-a-pack.md), which can live in a package
of their own.

## Legal use

PQLatte is for testing systems you own or are explicitly authorized to test.
See [SECURITY.md](https://github.com/evkir/pqlatte/blob/main/SECURITY.md) for reporting vulnerabilities in PQLatte itself.

## License

Apache-2.0. Built by [MASec Lab](https://maseclab.com).
