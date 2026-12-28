# Ground-truth lab

Targets with a known correct answer. PQLatte's verdicts are checked against
them on every relevant change (`.github/workflows/lab.yml`), so a regression
in classification shows up as a failed build, not as a wrong report.

## Run

```bash
make up        # doctor + build all images + start + verify against ground truth
make verify    # re-run the checks on a running lab
make lab-test  # run the attack packs against the running lab (also part of make up)
make down
```

`make doctor` alone checks the docker daemon, buildx, the venv and the package.

`lab/scope.toml` authorizes the lab's ports for `pqlatte scan`, for example
`pqlatte scan 127.0.0.1:14433 -s lab/scope.toml`. Active testing is allowed only
on the wolfSSL targets. The audit log goes to `.lab/audit.jsonl`. `lab/claims.toml` holds
claims about these servers, true and false, for `pqlatte claims check`.

Manual probe from the host (ports bind to 127.0.0.1 only):

```bash
openssl s_client -connect 127.0.0.1:14433 -tls1_3 -groups X25519:X25519MLKEM768 -brief </dev/null
```

## TLS targets (OpenSSL `s_server`, TLS 1.3 only)

| Service | Port | OpenSSL | Server groups | Expected verdict |
|---|---|---|---|---|
| `tls-pq-only` | 14431 | 3.5.10 | `X25519MLKEM768` | negotiated..negotiated |
| `tls-pq-tiered` | 14432 | 3.5.10 | `X25519MLKEM768/X25519` | negotiated..negotiated |
| `tls-pq-flat` | 14433 | 3.5.10 | `X25519MLKEM768:X25519` | **supported..negotiated** |
| `tls-classical` | 14434 | 3.5.10 | `X25519:secp256r1` | absent..absent |
| `tls-cve-2026-2673` | 14435 | 3.5.5 | `DEFAULT:-X448` | **supported..negotiated** |
| `tls-cve-2026-2673-fixed` | 14436 | 3.5.10 | `DEFAULT:-X448` | negotiated..negotiated |
| `tls-pq-nist-flat` | 14437 | 3.5.10 | `SecP256r1MLKEM768:secp256r1:X25519` | **supported..negotiated** |
| `tls-pq-p384` | 14438 | 3.5.10 | `SecP384r1MLKEM1024:secp384r1` | **supported..negotiated** |

In OpenSSL 3.5 group lists, `/` separates preference tiers and `:` separates
groups inside one tier. Within a tier the server takes any keyshare the client
already sent; across tiers it sends a HelloRetryRequest for the better group.

- `tls-pq-flat` puts both groups in one tier, so a PQ-capable client that
  key-shares X25519 first gets X25519. PQ is supported but not negotiated.
- `tls-cve-2026-2673`: on OpenSSL 3.5.0 to 3.5.5 (and 3.6.0 to 3.6.1) a group
  list built from `DEFAULT` loses its tiers, so the same downgrade happens with
  a config that looks correct. Fixed in 3.5.6 / 3.6.2.
- `tls-pq-nist-flat` and `tls-pq-p384` have PQ only on NIST curves. Clients
  that key-share X25519 or X25519MLKEM768 fall back to a classical group;
  most clients never get PQ. Before pack 0.2.0 the forced probe offered
  X25519MLKEM768 alone and reported `tls-pq-nist-flat` as ABSENT.

## Peer profiles

| Profile | Client groups | Role |
|---|---|---|
| `pq-first` | `X25519MLKEM768:X25519:secp256r1:secp384r1` | synthetic: key-shares only the X25519 hybrid |
| `classical-first` | `X25519:X25519MLKEM768:secp256r1:secp384r1` | synthetic: PQ-capable, key-shares X25519 |
| `nist-pq-first` | `SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519MLKEM768:secp256r1:secp384r1:X25519` | synthetic: prefers NIST-curve hybrids |
| `chrome-158`, `firefox-162`, `go-1.24`, `go-1.26`, `go-1.26.12`, `openssl-3.5`, `java-25.0.5` | see `src/pqlatte/clients.py`; `*` marks a key share | realistic: default offer of that client |
| `pq-only` | every hybrid and pure ML-KEM group | forced: decides supported vs absent |
| `classical-only` | `X25519:secp256r1` | control: checked, never classified |

The target verdict is the floor..ceiling range over realistic and synthetic
profiles (both have the role `realistic` in `ground_truth.json`).

What the real clients show:

- `tls-pq-flat` and `tls-cve-2026-2673` downgrade only `classical-first`. All
  seven client defaults key-share X25519MLKEM768 and get PQ there, so the
  `supported` floor stands for clients configured to key-share X25519 alone.
- `tls-pq-nist-flat`: only `go-1.26.12` gets PQ. It sends no X25519 share, so
  the server has to ask, and asks for SecP256r1MLKEM768.
- `tls-pq-p384`: `go-1.26` gets PQ, `go-1.26.12` does not. The newer Go sends a
  P-384 share, the flat list accepts it, and the connection stays classical.

## Certificate targets (tls-x509 pack)

The certificates are made when the container starts (`tls-openssl/pki.sh`), so
keys and dates differ on every start and the ground truth lists only algorithms.

| Service | Port | Certificates | Expected |
|---|---|---|---|
| `tls-x509-classical` | 14451 | P-256 signed by an RSA-3072 CA | ECC clients served, RSA and ML-DSA clients refused |
| `tls-x509-dual` | 14452 | P-256, and ML-DSA-65 signed by an ML-DSA-87 CA | the client's offer decides: classical or **post-quantum** chain |
| `tls-x509-weak` | 14453 | RSA-1024 signed with SHA-1, expired in 2021 | **three vulnerabilities** |

## Inventory targets (tls-inventory and ssh-inventory packs)

| Service | Port | Accepts | Expected |
|---|---|---|---|
| `tls-legacy` | 14454 | SSL 3.0 to TLS 1.2; GCM, CBC, 3DES, RC4, NULL and anonymous suites | **four vulnerabilities**; every suite found in every version it exists in |
| `tls-x509-classical` | 14451 | TLS 1.2 and 1.3, `s_server` defaults, ECDSA key | 7 + 3 suites, the 8 default groups, no vulnerability |
| `tls-classical` | 14434 | TLS 1.3 only, X25519 and P-256 | 3 suites, 2 groups, the other versions refused |
| `tls-pq-p384` | 14438 | TLS 1.3 only, SecP384r1MLKEM1024 and P-384 | 3 suites, 2 groups, the other versions refused |
| `tls-pq-1024-only` | 14439 | TLS 1.3 only, SecP384r1MLKEM1024 and MLKEM1024 | 3 suites, 2 groups, although Chrome or OpenSSL cannot connect by default |
| `tls-java` | 14476 | TLS 1.2 and 1.3, defaults of Tomcat 9 on Java 17, ECDSA key | 7 + 3 suites, 10 groups, no vulnerability; `tls-pq-negotiation` says **absent..absent** |
| `ssh-legacy` | 12225 | RSA-1024 and Ed25519 keys, `ssh-rsa`, group1, 3des-cbc, hmac-md5 | **four vulnerabilities** |
| `ssh-openssh-9.6`, `ssh-openssh-10.6` | 12221, 12222 | release defaults | no vulnerability |

The OpenSSL images are built with SSL 3.0, RC4 and 3DES, which a default build
leaves out: `tls-legacy` has to accept them and the client has to offer them. The
other targets do not accept them. OpenSSH 10.6 is linked with OpenSSL for RSA and
ECDSA keys; 9.6 is not, because its configure script refuses OpenSSL 3.5.

`tls-java` is a server of its own kind: Java answers a client without a common group with the
alert `unexpected_message`. Before `tls-pq-negotiation` 0.3.1 its verdict was inconclusive for
every client. The image is Tomcat's official one, pinned by digest, and makes its key at start.

## STARTTLS targets

Real servers from their official images, pinned by digest: `s_server` cannot do STARTTLS.
Each keeps its default TLS versions and suites. PostgreSQL makes its certificate at start,
Dovecot uses the one in its image.

| Service | Target | TLS 1.3 groups | Expected |
|---|---|---|---|
| `starttls-postgres-default` | `postgres://127.0.0.1:14471` | PostgreSQL 18 default: X25519, P-256 | **absent..absent** |
| `starttls-postgres-hybrid` | `postgres://127.0.0.1:14472` | `ssl_groups=X25519MLKEM768:X25519` | **supported..negotiated** |
| `starttls-postgres-off` | `postgres://127.0.0.1:14473` | TLS is off | an error, not absent |
| `starttls-dovecot` | `imap://127.0.0.1:14474`, `pop3://127.0.0.1:14475` | default of OpenSSL 3.5 | negotiated..negotiated |

## Library targets (tls-server-library pack)

`s_server` with OpenSSL 3.5.10 as a shared library. All four negotiate ML-KEM-768 or
ML-KEM-1024 with every client, and their handshakes look the same.

| Service | Port | libcrypto | Expected |
|---|---|---|---|
| `tls-library-sound` | 14461 | as released | **verified..verified** |
| `tls-library-broken` | 14462 | decapsulation leaves the last 32 bytes of the ciphertext out of its comparison | negotiated..negotiated, **one vulnerability** |
| `tls-library-musl` | 14463 | as released, built for musl, on Alpine | **verified..verified** |
| `tls-library-musl-broken` | 14464 | the same, with the comparison of `tls-library-broken` | negotiated..negotiated, **one vulnerability** |

We broke two of them ourselves; no OpenSSL release has this bug. It is the one of
wolfSSL 5.9.1, and for ML-KEM-1024 it fails at the same 23 bytes.

These four run on the host's network, on 127.0.0.1 only, and with your user id. The pack has
to reach the server's process and not Docker's proxy, and may then read its memory map
without root. `make up` sets `LAB_UID` and `LAB_GID`; without them it is 1000.

## Key-share targets (tls-key-share-checks pack)

wolfSSL's example server, three releases that all negotiate ML-KEM. The pack
runs tlsfuzzer from the `pqlatte-lab/tlsfuzzer` image (pinned commit) through
the published ports. `verify.py` sets `PQLATTE_TLSFUZZER` unless it is set.

The image runs the script through `wrapper.py` (GPLv2, see the file header): it
reaches the host over IPv4 or IPv6 and adds an SNI extension for host-name
targets, leaving the key-share mutations untouched. The lab targets are on
`127.0.0.1`, so no SNI is sent here; SNI and IPv6 were checked by hand against a
local `s_server` (the server logged the expected `server name` and nothing for
an IP target).

| Service | Port | Expected |
|---|---|---|
| `tls-wolfssl-5.8.4` | 14441 | **uses ML-KEM keys that fail the modulus check, and off-curve P-256/P-384 points** |
| `tls-wolfssl-5.9.0` | 14442 | ML-KEM keys refused; **off-curve points still used** |
| `tls-wolfssl-5.9.6` | 14443 | every probe refused with `illegal_parameter` |
| `tls-pq-nist-flat`, `tls-pq-p384` | 14437, 14438 | OpenSSL 3.5.10: no invalid key used; accepts the "hybrid" point encoding (remark) |
| `tls-classical` | 14434 | no ML-KEM group: `unchecked`, not a pass |

The two checks were added separately, which the lab confirms: the ML-KEM check in
5.9.0 (wolfSSL commit `2a08fbe3e`), the on-curve check for default builds in
5.9.1 (commit `0fb2d2ec1`, "fix invalid-curve attack"). The point encoding is the
subject of [openssl#33413](https://github.com/openssl/openssl/pull/33413).

tlsfuzzer's own `sanity` probe is not used as the control: it sends three hybrid
key shares at once, and wolfSSL 5.8.4 breaks on two (OpenSSL's client fails
there too), while a handshake with one works. The control is one normal
handshake per group.

## SSH targets (OpenSSH `sshd`, authentication disabled)

In SSH the **client's** `KexAlgorithms` order decides; the server only filters.
So the SSH gap is a mismatch of PQ sets: a server that dropped sntrup761 (it is
not a NIST algorithm) and a client that predates ML-KEM fall back to classical.

| Service | Port | OpenSSH | Server KEX | Expected verdict |
|---|---|---|---|---|
| `ssh-openssh-9.6` | 12221 | 9.6p1 | release default (sntrup761x25519) | negotiated..negotiated |
| `ssh-openssh-10.6` | 12222 | 10.6p2 | release default (mlkem768x25519 first) | negotiated..negotiated |
| `ssh-mlkem-only` | 12223 | 10.6p2 | `mlkem768x25519-sha256,curve25519-sha256` | **supported..negotiated** |
| `ssh-classical` | 12224 | 10.6p2 | `curve25519-sha256` | absent..absent |

SSH profiles: `mlkem-first` (OpenSSH 10 order) and `sntrup-first` (OpenSSH
9.0-9.8 order) are realistic, `pq-only` offers every PQ KEX (forced),
`classical-only` is the control. sntrup761 counts as PQ for the verdict;
policy compliance (FIPS 203, CNSA 2.0) is a separate check.

Manual probe: `ssh -vv -p 12223 -o KexAlgorithms=sntrup761x25519-sha512@openssh.com,curve25519-sha256 x@127.0.0.1 2>&1 | grep "kex: algorithm"`

## KEM harness targets (mlkem-implicit-rejection pack)

The pack talks `pqlatte-kem-harness/1` to a harness inside each image
(`docker run -i --network none --read-only ...`, command in
`ground_truth.json`) and demands the exact rejection key for every mutated
ciphertext: `J(z‖c)` for ML-KEM, `KDF(z‖H(c))` for Kyber round 3. A level a
harness cannot do is `unchecked`, never a failure.

| Image | Library | Expected |
|---|---|---|
| `wolfssl:5.9.1-avx2` | wolfSSL 5.9.1, AVX2 | 1024: **23 originals returned, bytes 1537..1567**; vulnerable |
| `wolfssl:5.9.1-c` | wolfSSL 5.9.1, C | all levels pass |
| `wolfssl:5.9.2-avx2` | wolfSSL 5.9.2, AVX2 | all levels pass |
| `pqc-kyber:0.7.1-avx2` | pqc_kyber 0.7.1 (Kyber r3), AVX2 | 768: **all 1088 mutations give a key other than the rejection key**; vulnerable (RUSTSEC-2026-0290) |
| `pqc-kyber:0.7.1-ref` | pqc_kyber 0.7.1, reference | 768 passes; 512/1024 unchecked (one level per build) |
| `liboqs:0.17.0` (`kem`) | liboqs 0.17.0 through PQLatte's adapter | all levels pass |

`pqc-kyber:0.7.1-avx2` is the reason the pack checks the rejection key and
not only the original secret: its `cmov` never copies `z`, so decapsulation
returns `KDF(K'‖H(c'))`, which differs from the original secret for every
mutation. Comparing with the original secret only (what the lab's first
probe, `mlkem-tail`, did) counts 0 accepted here; the harness suite reports
all 1088 positions as broken.

wolfSSL 5.7.0-5.9.1 AVX2 compares 1536 of 1568 ML-KEM-1024 ciphertext bytes.
Tail mutations that leave the decrypted message unchanged return the
original key (23 of 32 with these seeds); the others are caught by
re-encryption of the compared part. The same release is safe on the C path:
version alone does not decide exposure, the build and the CPU do. The KEM
ground truth requires an AVX2 host.

### Client suite (tls-client-rejection pack)

Here the pack listens and the image connects to it, nine times: one control
handshake and eight probes, each with one bit of the ML-KEM-1024 ciphertext
changed in `c2`. The images carry wolfSSL's example client, run with
`--pqc SecP384r1MLKEM1024`.

| Image | Client | Expected |
|---|---|---|
| `wolfssl-tls:5.9.1-avx2` | wolfSSL 5.9.1, AVX2 | **accepts the probes at bytes 1544 and 1567**, rejects the six below 1536; vulnerable (CVE-2026-10097) |
| `wolfssl-tls:5.9.1-c` | wolfSSL 5.9.1, C | rejects all eight |
| `wolfssl-tls:5.9.6` | wolfSSL 5.9.6 | rejects all eight |

The split at 1536 is the bug itself: that build compares 1536 of 1568 bytes,
so only probes past it survive the comparison. The suite needs an AVX2 host,
like the KEM one, and the images are built under the `clients` profile.

### SSH client suite (ssh-client-rejection pack)

The same shape over SSH: the pack listens, the image connects nine times,
and the probes are the same `c2` bits of an ML-KEM-1024 ciphertext. The
images carry wolfSSH 1.6.0's example client, which picks
`mlkem1024nistp384-sha384` because that is all the pack offers.

| Image | Built against | Expected |
|---|---|---|
| `wolfssh:1.6.0-wolfssl-5.9.1-avx2` | wolfSSL 5.9.1, AVX2 | **accepts the probes at bytes 1544 and 1567**, rejects the six below 1536; vulnerable (CVE-2026-10097) |
| `wolfssh:1.6.0-wolfssl-5.9.1-c` | wolfSSL 5.9.1, C | rejects all eight |
| `wolfssh:1.6.0-wolfssl-5.9.6` | wolfSSL 5.9.6, AVX2 | rejects all eight |

wolfSSH decapsulates with whatever wolfSSL it was built against, so the
boundary is at 1536 here too. This suite needs an AVX2 host and the
`clients` profile as well.

### Wycheproof suite (mlkem-wycheproof pack)

The same images run the vendored Wycheproof ML-KEM vectors (200/201/202 per
level). wolfSSL 5.9.1 AVX2 fails tcId 201 and 202 of ML-KEM-1024, both
MalleableCiphertext vectors that modify the ciphertext tail: an independent
confirmation of CVE-2026-10097. 5.9.1 C, 5.9.2 AVX2 and
liboqs 0.17.0 pass all 603.
pqc_kyber is Kyber round 3, so the FIPS 203 vectors do not apply and every
level is `unchecked`.

## Signature harness targets (mldsa-wycheproof pack)

The pack talks `pqlatte-sig-harness/1` and runs the vendored Wycheproof ML-DSA
vectors: 180/210/241 for verification and 78/88/79 for signing.

| Image | Library | Expected |
|---|---|---|
| `ml-dsa:0.1.0-rc.3` | RustCrypto ml-dsa 0.1.0-rc.3 | per level **1 repeated hint accepted, 1 valid signature refused**; vulnerable |
| `ml-dsa:0.1.3` | RustCrypto ml-dsa 0.1.3 | all levels pass |
| `liboqs:0.17.0` (`sig`) | liboqs 0.17.0 through PQLatte's adapter | all levels pass |

The two failures of 0.1.0-rc.3 are its two published verification bugs. tcId
18/19/21 ("signature with a repeated hint") is CVE-2026-24850: indices were
compared with `<=` instead of `<`. tcId 147/161/174 ("signature that calls
use_hint(1, 0)") is GHSA-h37v-hp6w-2pp8: zero low bits were treated as positive.
The vector uses a crafted key; the advisory says honest signatures can hit the
same case, rarely.

## Signature harness targets (slhdsa-checks pack)

Per parameter set 7 verification and 4 signing vectors by NIST, then one bit
flipped in every hash value of a valid signature. All 12 sets take most of a
minute per target, so `make verify` runs all of them, the targets side by side,
and `make lab-test` runs two.

| Image | Library | Expected |
|---|---|---|
| `slh-dsa:0.2.0` | RustCrypto slh-dsa 0.2.0 | all sets pass |
| `slh-dsa:0.2.0-weak` | the same, **broken by us**: one byte of the root is compared | NIST's vectors pass in all sets; changed signatures accepted in 11 of 12; vulnerable |
| `liboqs:0.17.0` (`sig`) | liboqs 0.17.0 through PQLatte's adapter | all sets pass |

SHA2-128s passes on the weak build by chance: it has the fewest hash values
(491), and each changed signature has a 1 in 256 chance to be accepted.

## Adding a target

1. Add a service to `compose.yaml` with a fixed image version and config,
   under the right suite in `ground_truth.json`.
2. Run the four probes and record the exact lines in `ground_truth.json`,
   with the verdict range you expect **and why** (comment in compose).
3. `python lab/verify.py` must pass; then try breaking one expectation and
   confirm it fails.

Images: OpenSSL and OpenSSH built from release tarballs pinned by sha256,
wolfSSL, liboqs and tlsfuzzer from git pinned by commit, Rust crates by
Cargo.lock; base images
pinned by digest; containers read-only, no capabilities, non-root.
