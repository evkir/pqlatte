# PQLatte

**Offensive post-quantum cryptography verification framework.**
A framework for security researchers and auditors: test packs, engines and
evidence-backed verdicts, so that "we support ML-KEM" becomes a claim you can
prove or disprove on the wire and in the code.

> Status: **pre-alpha (0.0.x)**. The verdict model, the plugin API, ten packs
> and the JSON, SARIF, CBOM and HTML reports work. See [Not built yet](#not-built-yet)
> for the planned parts that do not exist. Interfaces may change.

Background research: [Supported, Not Negotiated](https://maseclab.com/research/supported-not-negotiated/).

## Why

Most PQC tooling answers *"is post-quantum offered?"*. That is the wrong question.
A server can list `X25519MLKEM768` and still fall back to classical key exchange
for every client whose offer does not match its configuration, or ship an ML-KEM implementation that leaks its
secret key. PQLatte asks two harder questions:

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

## Architecture

```
targets ─► scope ─► attack packs ─► engines ─► evidence ─► findings ─► verdict engine ─► report
                       (plugins)     (OpenSSL 3.5, OpenSSH,           (per peer)   (floor/ceiling)
                                      tlsfuzzer, harnesses)
```

- **Scope** decides what may be tested before anything connects.
- **Attack packs** are plugins discovered via the `pqlatte.packs` entry point.
- **Engines** are existing, proven tools that PQLatte orchestrates rather than
  re-implements. The core has no hard dependency on liboqs.
- **Verdict engine** aggregates findings across peer profiles.

### Not built yet

Part of the v0.1.0 plan, absent from the code today:

- documentation beyond this README.

## Built-in packs

| Pack | Surface | Engine | Question |
|---|---|---|---|
| `tls-pq-negotiation` | TLS 1.3 | OpenSSL 3.5+ `s_client` | Is ML-KEM selected for the default offers of Chrome, Firefox, Go, OpenSSL and Java (and three synthetic orders), or only supported? |
| `tls-key-share-checks` (opt-in) | TLS 1.3 | tlsfuzzer `test-tls13-mlkem.py` | Does the server refuse malformed hybrid key shares: ML-KEM coefficients ≥ q, off-curve points, wrong length? |
| `tls-x509` | TLS 1.2, 1.3 | OpenSSL 3.5+ `s_client` | Which certificate chain does the server send to an RSA, an ECC and an ML-DSA client, and is any of it weak or expired? |
| `tls-inventory` | SSL 3.0 to TLS 1.3 | OpenSSL 3.5+ `s_client` | Which protocol versions and cipher suites does the server accept, and are any broken or deprecated? |
| `ssh-inventory` | SSH | OpenSSH 9.9+ `ssh -vv` | Which key exchanges, host keys, ciphers and MACs does the server offer, and how large is its RSA key? |
| `ssh-pq-kex` | SSH | OpenSSH 9.9+ `ssh -vv` | Do ML-KEM-first and sntrup-first clients both end up on a PQ hybrid key exchange? |
| `mlkem-implicit-rejection` | KEM library | `harness:<command>` speaking `pqlatte-kem-harness/1` | Does every mutated ciphertext decapsulate to the FIPS 203 rejection key `J(z‖c)` (Kyber r3: `KDF(z‖H(c))`)? |
| `mlkem-wycheproof` | KEM library | same harness | Does the library pass every Wycheproof ML-KEM vector (keygen from seed, decapsulation incl. malleable ciphertexts, refusal of malformed input)? |
| `mldsa-wycheproof` | ML-DSA library | `sig-harness:<command>` speaking `pqlatte-sig-harness/1` | Does the library accept every valid and refuse every invalid Wycheproof ML-DSA signature, and are its keys and signatures exact? |
| `slhdsa-checks` | SLH-DSA library | same harness | Does the library pass NIST's vectors for all 12 parameter sets, and does it refuse a signature with one bit changed in any of its hash values? |

The TLS client profiles (`src/pqlatte/clients.py`) reproduce each client's group
order and key shares, not its whole ClientHello: a server that reacts to JA3/JA4
fingerprints may answer the real product differently. Chrome, Go and OpenSSL
profiles are tested against recorded ClientHellos; Firefox and Java are read
from release sources. OpenSSL 4.x is not covered: its default list has an SM2
hybrid the 3.5 engine cannot send.

`tls-x509` makes one connection per client type, because a server with several
certificates picks one by the signature algorithms it is offered. It reports key
type and size, signature algorithm, validity and issuer links for each
certificate, and says whether the chain is classical, partly or fully
post-quantum. These are vulnerabilities: a key below 112 bits of security, a
SHA-1 or MD5 signature, a certificate outside its validity period. A chain can
be `passed` and classical: RSA-2048 is sound today, and NIST IR 8547 deprecates
all RSA, ECDSA and EdDSA signatures after 2030. Not checked: whether a root is
trusted, revocation, and certificates the server does not send, the root
included. TLS has no usable SLH-DSA offer in OpenSSL, so an SLH-DSA server key is
not found. A composite or other unknown algorithm is shown by its OID and does
not pass.

`tls-inventory` finds suites by elimination: it offers everything, notes the
server's choice, offers the rest, and stops at a refusal. That is one connection
per accepted suite and one more per version, so with the default limit of 60
connections a minute a server with many suites takes minutes. These are
vulnerabilities: no encryption, no server authentication, RC4 or a 64-bit block
cipher, and SSL 3.0, TLS 1.0 or TLS 1.1 at all. RSA key transport is a remark.
The result depends on what the client can offer. A distribution's OpenSSL usually
has no SSL 3.0, RC4 or 3DES; the pack then says `not checked` for them. `make
engine` gives you a build that has all three. Never checked: SSL 2.0, export, PSK
and single-DES suites, and the size of DHE groups.

`ssh-inventory` reads the lists a server sends before anything is agreed, then
makes one key exchange per kind of host key; it never authenticates. These are
vulnerabilities: the SHA-1 and 1024-bit key exchanges RFC 9142 advises against,
RSA keys under 2048 bits, `ssh-dss`, `ssh-rsa` (SHA-1 signatures), RC4 and 64-bit
block ciphers, MD5 MACs. An unknown name, or a key that was not received, does not
pass.

`tls-key-share-checks` sends malformed handshakes, so it runs only when named
with `-p`; use it on servers you may test. It needs tlsfuzzer (GPLv2, a separate
program that is not shipped with PQLatte). `$PQLATTE_TLSFUZZER` is the command
that starts the script, for example the lab image:

```bash
make build
export PQLATTE_SCOPE=lab/scope.toml
export PQLATTE_TLSFUZZER="docker run --rm --network host pqlatte-lab/tlsfuzzer:51aad6e"
pqlatte scan 127.0.0.1:14441 -p tls-key-share-checks
```

tlsfuzzer fails a server for any answer but a fatal `illegal_parameter`. The
pack splits that: going on with an invalid key is a vulnerability; a refusal with
another alert, or a valid point in a forbidden encoding, is a remark. A group
is judged only if a normal handshake works before and after the probes;
otherwise it is `unchecked`, which does not change the exit code. The lab image
runs the script through a small GPLv2 wrapper (`lab/tlsfuzzer/wrapper.py`) that
reaches the host over IPv4 or IPv6 and sends an SNI extension for host-name
targets, so servers that pick a certificate by SNI (any CDN) are reached; it
does not change how key shares are built. Limits that remain: the server must
use TLS 1.3 middlebox compatibility mode, and 4 ML-KEM coefficients per group
are tried, not all of them. A pass means these probes were refused, not that
the implementation is correct.

The KEM pack compares each answer with the exact rejection key, not just with
the original secret, so it also catches a rejection step that is skipped
outright (RUSTSEC-2026-0290 class), not only compares that miss part of the
ciphertext (CVE-2026-10097 class). It is a library test: over TLS or SSH the
client decapsulates with ephemeral keys, so this cannot be observed remotely.
A harness is a small program per library; see
`src/pqlatte/engines/kem_harness.py` for the protocol.

`mldsa-wycheproof` runs the Wycheproof vectors of FIPS 204: verification, key
generation from a seed and the exact signature. Accepting an invalid signature
is HIGH. MEDIUM is for accepting only a second encoding of a genuine signature,
for refusing a valid one, or for a wrong key or signature. It finds both
verification bugs published for RustCrypto's ml-dsa 0.1.0-rc.3 (CVE-2026-24850
and GHSA-h37v-hp6w-2pp8). Not checked: signing vectors that give only the hash
mu, HashML-DSA, private keys in expanded form, how a library draws its
randomness, and timing. The protocol is in `src/pqlatte/engines/sig_harness.py`.

`slhdsa-checks` runs a selection of NIST's ACVP vectors for FIPS 205: per
parameter set 7 for verification and 4 for key generation and signing. Then it
flips one bit in each of the 491 to 1558 hash values of a valid signature, and
every such signature must be refused. That second part finds what the vectors
miss: a verifier that compares one byte of the root instead of all of them
passes all 84 verification vectors, and the scan caught it in 11 of the 12
parameter sets (a changed signature still gets through one time in 256, so one
set alone can be lucky). Accepting an invalid or changed signature is HIGH;
MEDIUM is for accepting only a signature with bytes after its end, for refusing
a valid one, or for a wrong key or signature. We know of no released library
that fails, so the lab builds that broken verifier itself. Not checked:
HashSLH-DSA, the limit of 255 bytes on contexts, how a library draws its
randomness, fault attacks and timing.

liboqs needs no harness of its own. PQLatte ships an adapter that loads the
shared library in a separate process:

```bash
export PQLATTE_LIBOQS=/usr/local/lib/liboqs.so   # or let it find the system's
pqlatte scan "harness:python -m pqlatte.adapters.liboqs kem"
pqlatte scan "sig-harness:python -m pqlatte.adapters.liboqs sig"
```

liboqs takes keys and ciphertexts without a length, so the adapter checks those
lengths itself; a pass on such a vector says nothing about liboqs.

The OpenSSL engine uses `$PQLATTE_OPENSSL` or `openssl` on `PATH` and refuses
anything older than 3.5; the OpenSSH engine uses `$PQLATTE_SSH` or `ssh` and
refuses anything older than 9.9. The SSH probe never authenticates: a relay on
loopback ends each connection after the key exchange, before ssh sends a user
name, and user config, keys, agent and all auth methods are off. OpenSSH 9.8
and newer still counts such connections (`PerSourcePenalties`, 1 s each) and
blocks an address for a while above 15 s. The default 60 connections a minute
stays below that; if a server blocks you, the pack fails with that reason, exit
code 2. `make engine` copies the lab's OpenSSL 3.5.10 and OpenSSH 10.6 clients
to `.lab/bin/`. An ssh built without OpenSSL cannot talk to servers that only
have RSA or ECDSA host keys; the result is then inconclusive, never a false
ABSENT. The lab's client has both.

Network packs run against every network target given, so pick them with `-p`
when a scan mixes TLS and SSH ports. Library packs (KEM, signatures) only take
`harness:<command>` targets and network packs never do; a target that no
selected pack accepts is a usage error.

## Scope

A network target is tested only if a scope file authorizes it. Without one the
scan is refused; there is no flag to turn this off.

```toml
# scope.toml
version = 1
name = "ACME staging, December"
expires = 2026-12-31              # optional, last valid day
exclude = ["pay.example.com", "10.0.0.5"]
connections_per_minute = 60       # default, all targets together
audit_log = "pqlatte-audit.jsonl" # default, next to this file

[[target]]
host = "example.com"
ports = [443]
allow = ["discovery"]             # default

[[target]]
host = "10.0.0.0/24"
ports = [22, 8443]                # or "any"
allow = ["discovery", "active"]
```

```bash
pqlatte scope check example.com 10.0.0.5:8443 -s scope.toml   # connects to no target
pqlatte scan example.com -s scope.toml                        # or $PQLATTE_SCOPE
```

- **Hosts** are names, addresses or networks. `*` is refused. A name covers its
  subdomains only with `subdomains = true`. `ports` is mandatory.
- **`discovery`** packs send only what a normal client sends. **`active`** packs
  send malformed input. `pqlatte packs show NAME` says which one a pack needs; a
  third-party pack that does not say counts as active. Both kinds connect to the
  target: PQLatte has no purely passive pack.
- **`exclude`** wins over every target and covers subdomains. If an address is
  excluded, names are resolved first and refused if they point to it.
- One target that is not authorized stops the scan before the first connection.
  A pack you did not name with `-p` is only `SKIPPED` if the target allows others.
- The **audit log** gets one JSON line before and after each pack run, and one
  per refusal. The report carries the scope's name and SHA-256.

Limits: a name authorizes whatever address it resolves to, and the engine
resolves it again after the check. The rate limit works because packs call
`ctx.before_connection()`; a third-party pack that does not is not slowed down.
`harness:` commands are local programs and need no scope. The scope stops
mistakes, not an operator who edits the file, and the log is not tamper-proof.

## Scan

```bash
export PQLATTE_SCOPE=scope.toml
pqlatte scan example.com 10.0.0.5:8443 '[2001:db8::1]:443'
pqlatte scan example.com -p tls-pq-negotiation -f sarif -o pqlatte.sarif --fail-under negotiated
```

Text output is one line per target and pack: `target  pack  floor..ceiling  peer=verdict,...`.
After that comes one `classical` line per target and family (RSA, ECC, FFDH, DSA):
the certificate keys, host keys and key exchanges all packs together saw used,
accepted or listed. It is what a PQ migration has to replace on that port, and it
is `classical` in the JSON report. PQ hybrids are not in it.
`-f json` writes the full report with every finding and its evidence; `-f sarif`
writes SARIF 2.1.0 where an ABSENT floor is an error, SUPPORTED a warning,
NEGOTIATED and above a pass, and inconclusive or crashed runs stay open.

`-f html -o report.html` writes one page for people: proven vulnerabilities, worst
first, the verdict range of each target with the clients behind it, what could
not be assessed and why, the classical cryptography to replace, every piece of
evidence, and the command to run it again. It has no overall score. Names sent
by the target are escaped, invisible and direction-changing characters are shown
as codes, and the page has no script and loads nothing.

A saved JSON report can be turned into any other format without a new scan:

```bash
pqlatte scan example.com -f json -o scan.json
pqlatte report scan.json -o report.html        # or -f sarif, cbom, text
```

`-f cbom` writes a CycloneDX 1.7 CBOM with what the scan observed: endpoints
with the key exchanges they actually selected per client, the certificates they
sent, the cipher suites they accept and the host keys they hold, libraries with
the parameter sets that were checked, and proven vulnerabilities. It is
evidence for a CBOM, not a full one: source code and files are not looked at,
and the document says so (`compositions: incomplete`). Targets that could not
be assessed are listed in the metadata, not as assets.

| Exit | Meaning |
|---|---|
| 0 | scan ran; no threshold given or every target met it |
| 2 | bad arguments, a target is not authorized, or a pack failed on some target |
| 3 | a target's floor is below `--fail-under`, or some peer was inconclusive |
| 4 | a pack proved a vulnerability (one SARIF `fail` result per vulnerability) |
| 5 | a target got no conclusive result: from any pack, or from a pack named with `-p` |

Codes are checked in the order 2, 4, 3, 5; the first that applies is returned.

## Benchmarks

```bash
pqlatte bench "harness:python -m pqlatte.adapters.liboqs kem"
pqlatte bench "sig-harness:python -m pqlatte.adapters.liboqs sig" \
  "sig-harness:docker run --rm -i pqlatte-lab/ml-dsa:0.1.3" --set 65 -f json -o bench.json
```

For each parameter set and operation: median with its 95% confidence interval,
95th percentile, mean, and CPU time as a share of elapsed time; plus the sizes of
public keys, ciphertexts and signatures. Give several libraries to measure them
set by set, next to each other. `--seconds` sets the time per operation.

The harness times itself, because the pipe to it is slower than ML-KEM. That is
the `bench` request in `src/pqlatte/engines/harness.py`; it is optional, and a
harness without it is reported as not measured (exit code 5). The liboqs adapter
and the lab's wolfSSL, ml-dsa and slh-dsa harnesses have it, pqc_kyber's does not.

Read the numbers with care:

- The interval covers one run. Another load, clock speed or machine moves the
  result by more than that; a CPU share well below 100% means it was disturbed.
- Libraries do not all do the same work: RustCrypto's ml-dsa signs from the
  32-byte seed here and expands it each time, liboqs starts from the longer key.
- The liboqs adapter calls it from Python, which adds about a microsecond.
- Peak memory is that of the whole harness process: for the liboqs adapter,
  mostly Python itself.
- Speed says nothing about constant time. PQLatte has no timing attack test.

## Ground-truth lab

`lab/` holds Docker targets with known correct answers, including the
supported-but-not-negotiated case and CVE-2026-2673 (OpenSSL 3.5.5 vs 3.5.10).
CI verifies PQLatte's verdicts against them. See [lab/README.md](lab/README.md).

## Install (dev)

```bash
git clone https://github.com/evkir/pqlatte && cd pqlatte
uv venv && . .venv/bin/activate
uv pip install -e ".[dev]"
git config core.hooksPath .githooks   # commit gate: ruff, mypy, pytest
pqlatte --version
pqlatte packs list
pqlatte packs show NAME
```

## Writing a pack

```toml
[project.entry-points."pqlatte.packs"]
my-pack = "my_pkg.pack:MyPack"
```

```python
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity


class MyPack(AttackPack):
    info = PackInfo(
        name="my-pack", version="0.1.0", summary="What it tests", surfaces=frozenset({Surface.TLS})
    )
    activity = Activity.DISCOVERY  # default is ACTIVE
    default_port = 443

    # Call ctx.before_connection() before each connection, yield
    # pqlatte.evidence.Finding objects.
    def run(self, ctx: RunContext): ...
```

## Legal use

PQLatte is for testing systems you own or are explicitly authorized to test.
See [SECURITY.md](SECURITY.md) for reporting vulnerabilities in PQLatte itself.

## License

Apache-2.0. Built by [MASec Lab](https://maseclab.com).
