# Changelog

Interfaces may change in any 0.x release; what changed is listed here.

## Unreleased

- `tls-server-library` finds the libcrypto that a running TLS server has loaded and tests
  its ML-KEM. It is the first pack that reports `verified`. Linux, on the server itself.
- An adapter for OpenSSL 3.5 and newer: ML-KEM, ML-DSA and SLH-DSA.
- The text output shows the checks of a pack that has both a verdict and checks.

## 0.1.0 - 2026-12-23

The first release with content. 0.0.1 only reserved the name.

### Servers

- `tls-pq-negotiation` and `ssh-pq-kex` replay the offers of real clients, one handshake
  each, and report a range: what every client got and what the best one got.
- `tls-key-share-checks` finds servers that use malformed ML-KEM hybrid key shares. It
  needs tlsfuzzer and runs only when named with `-p`.
- `tls-x509`, `tls-inventory` and `ssh-inventory` list certificates, protocol versions,
  cipher suites, host keys and algorithms, and what is weak or classical among them.

### Libraries

- `mlkem-implicit-rejection` asks for the exact rejection key after a change in every
  byte of a ciphertext.
- `mlkem-wycheproof` and `mldsa-wycheproof` run the Wycheproof vectors, `slhdsa-checks`
  NIST's, and a change in every hash value of an SLH-DSA signature.
- `pqlatte bench` measures time, CPU, memory and sizes.
- Any library can be tested through a small program (harness). An adapter for liboqs is
  included.

### Framework

- Verdicts from `absent` to `verified` that cannot claim more than their evidence.
- A mandatory scope file for network targets, a rate limit and an audit log.
- Reports as text, JSON, HTML, SARIF 2.1.0 and CycloneDX 1.7 (CBOM).
- Packs from other packages through the `pqlatte.packs` entry point.

### Not in this release

No STARTTLS, QUIC or VPN protocols, no search for services, no timing tests, and no
built-in pack that reports `verified`. The
[limitations](https://github.com/evkir/pqlatte/blob/main/docs/methodology/limitations.md)
have the full list.
