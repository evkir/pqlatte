# Changelog

Interfaces may change in any 0.x release; what changed is listed here.

## Unreleased

- Corrected: the [comparison](https://github.com/evkir/pqlatte/blob/main/docs/research/comparison.md)
  said that no other tool sends a client a changed ML-KEM ciphertext over the wire. The
  conformance suite of PQ Crypta does, for QUIC clients.

## 0.9.0 - 2026-12-29

For people who write packs: what they may rely on is written down, and a mistake that could hide
a result of their packs is corrected.

- **Fixed: a scan dropped what a pack yielded if it was not a `Finding`, `Evidence` or
  `Vulnerability`**, in all versions so far. A failed check that a pack yielded as a dict was
  missing from the report, and the run looked clean. It ends with an error now. The built-in packs
  were never affected.
- New: [the pack API](https://github.com/evkir/pqlatte/blob/main/docs/architecture/pack-api.md),
  the names that a pack of yours may rely on and what stays the same for them in 1.x. It is in
  force from 1.0. A snapshot of these names and packs written for older versions guard it.
- `pqlatte packs list` names a pack without a `run` method, or with a constructor that needs an
  argument. Until now it failed only in the scan.
- Fixed: the example pack was `inconclusive` instead of `absent` for Java servers without ML-KEM.
  0.8.1 corrected that in `tls-pq-negotiation` only. If your pack began as a copy, use
  `pqlatte.tls.REFUSALS` in place of its own list. The example packs state the versions of
  PQLatte they work with.
- The [client page](https://github.com/evkir/pqlatte/blob/main/docs/research/client-families.md) has
  Firefox, NSS, GnuTLS, PuTTY, libssh and OpenSSL 4.0 now, thirteen families in all. Every one of the
  new clients rejects a changed ML-KEM ciphertext. All TLS clients were measured again after the
  correction in 0.8.1, with the same results.
- New `tools/client_control.py` in the repository: it puts an honest handshake before every changed
  one, so that a client that breaks off for another reason is not taken for one that refuses.

## 0.8.1 - 2026-12-29

The inventory packs were compared with 61 servers, by a prober that uses neither OpenSSL nor
ssh. See [The inventory packs against real servers](https://github.com/evkir/pqlatte/blob/main/docs/research/inventory-servers.md).

- **Fixed: `tls-client-rejection` said `passed` for a client that kept the connection open and
  stayed silent after a changed ciphertext**, in 0.6.0 to 0.8.0. The correction in 0.8.0 covered
  only clients that no longer connect or send no ClientHello. Such a probe is `unclear` now.
  The report of an older version does not tell a silent client from one that refused, so run
  the pack again. `ssh-client-rejection` did this right.
- **Fixed: `tls-pq-negotiation` was `inconclusive` instead of `absent` for Java servers without
  ML-KEM.** Java refuses with the alert `unexpected_message`, which did not count as a refusal.
  Measured with Tomcat 9 on Java 17. For the same servers `tls-inventory` said that its list of
  groups may be cut short.
- Fixed: the same for servers that close the connection without an alert, such as lighttpd with
  GnuTLS. It counts as a refusal if it happens twice in a row and the server still works.
- Fixed: `ssh-inventory` called Dropbear's `kexguess2@matt.ucc.asn.au` an unknown key exchange,
  and the SHA-2 algorithms with names in `@ssh.com` unknown.
- `ssh-inventory` names the host keys that the installed `ssh` cannot ask for, such as
  `ssh-dss` with OpenSSH 10. Before, it said that they were not received.
- `tls-inventory` says in its evidence which kinds of suites it never offers. Static ECDH is one
  of them, and `rabbitmq:4` accepts it by default.
- The lab has a Java server without ML-KEM.
- `tls-pq-negotiation` is 0.3.1, `tls-inventory` 0.2.1, `tls-server-library` 0.2.1,
  `ssh-inventory` 0.1.1 and `tls-client-rejection` 0.1.2.

## 0.8.0 - 2026-12-28

The JSON files have published schemas. Four mistakes were found on the way, and two of them
could call something good that was not.

- **Fixed: `tls-client-rejection` and `ssh-client-rejection` said `passed` when the client
  finished the control handshake and then stopped answering**, in 0.6.0 to 0.7.1. Such a
  check is unclear now, as the documentation always said. If you have a `passed` from these
  packs, look at its `results`: a byte marked `unclear` was not tested. Both packs are
  0.1.1.
- **Fixed: `pqlatte verify` ended with exit code 0 and `not judged again` for a signed report
  that breaks the rules**, such as a `verified` without a passed test. It ends with 3 now.
- `pqlatte verify` also derives the verdict on each client from its handshake and the outcome
  of each test from its numbers. A client with X25519 that is called `negotiated` is found.
- A file with an unknown `schema_version` is refused with a message that says so. Until now
  nothing compared the version.
- New command `pqlatte schema` prints the JSON Schema of the files that `scan`,
  `claims check`, `discover` and `bench` write, and of the evidence of the built-in packs. See
  [Report format](https://github.com/evkir/pqlatte/blob/main/docs/methodology/report-format.md),
  which also says when the version changes.
- New [genuine and forged reports](https://github.com/evkir/pqlatte/blob/main/examples/README.md#reports)
  to test programs that read them.

Files of all earlier releases can still be read.

## 0.7.1 - 2026-12-28

The container image now runs every pack. The code of the package is that of 0.7.0.

- `tls-key-share-checks` works in the image: tlsfuzzer is in it, as a separate program under its
  own licence, the GPLv2.
- `tls-server-library` works from the image, with options that let it see the server's
  process. See
  [Test the library of a running server](https://github.com/evkir/pqlatte/blob/main/docs/methodology/container.md#test-the-library-of-a-running-server).
- `claims draft` reads PDF files in the image.
- The image is for 64-bit Arm as well as x86-64, under the same name.

## 0.7.0 - 2026-12-28

The first beta. The packs, verdicts and formats are those of 0.6.0; new is a way to run them
without installing OpenSSL or OpenSSH.

- [Container image](https://github.com/evkir/pqlatte/blob/main/docs/methodology/container.md)
  `ghcr.io/evkir/pqlatte`, linux/amd64: PQLatte with OpenSSL 3.5.10 and OpenSSH 10.6. With the
  OpenSSL 3.0 of Ubuntu 24.04 the TLS packs end in an error; the image runs there. It holds the
  wheel from PyPI, runs without root and capabilities, and is attested.
- Its verdicts are compared with the lab's known answers on every change to it.
- `tls-server-library` and `tls-key-share-checks` do not work in this version of the image.

## 0.6.0 - 2026-12-27

Clients can be tested, not only servers: PQLatte now listens and asks a TLS or SSH client
whether it rejects an ML-KEM ciphertext that cannot re-encrypt to itself. A server's own
library can be tested inside Alpine containers, and the documentation of popular servers and
the answers of nine client families were measured and written down.

- `ssh-client-rejection` follows the client's order when it picks the host key algorithm,
  as RFC 4253 section 7.1 says, instead of its own. Go's `x/crypto/ssh` refuses a signature
  under any other algorithm, so it could not finish the control exchange at all.
- The SSH engine also speaks `aes256-ctr` with `hmac-sha2-256`, so clients built without
  GCM, Dropbear among them, can be asked the question too.
- New [research page](https://github.com/evkir/pqlatte/blob/main/docs/research/client-families.md):
  nine client families asked over the wire. Chromium, Go, Node, Java, rustls, OpenSSH,
  Dropbear and OpenSSL all reject every changed ciphertext; only the wolfSSL build already
  known to be affected by CVE-2026-10097 accepts one. No new vulnerability was found.
- New pack `ssh-client-rejection`: the same question over SSH, where the hybrid key
  exchanges of RFC 10042 also have the server encapsulate. The shared secret goes into the
  exchange hash the server signs, so a client that rejects correctly cannot verify that
  signature. wolfSSH 1.6.0 on wolfSSL 5.9.1 with AVX2 accepts a ciphertext changed at byte
  1544 or 1567 of `mlkem1024nistp384-sha384`; the same release on the C path and 5.9.6
  reject all eight probes. See
  [the pack](https://github.com/evkir/pqlatte/blob/main/docs/methodology/packs.md#ssh-client-rejection).
- New pack `tls-client-rejection`, and with it a target that listens:
  `client:<address>:<port>`. It asks a TLS client whether it rejects an ML-KEM ciphertext
  that cannot re-encrypt to itself, which is what FIPS 203 requires. wolfSSL 5.9.1 built with
  AVX2 takes such a ciphertext and finishes the handshake; the same release on the C path,
  5.9.6 and OpenSSL 3.5.10 abort. That is CVE-2026-10097 seen from outside the client, with
  no access to its library. See
  [the pack](https://github.com/evkir/pqlatte/blob/main/docs/methodology/packs.md#tls-client-rejection).
- The claim that implicit rejection cannot be checked over the network was too strong and is
  corrected in the docs: recovering a key needs a static key and many queries, detecting the
  missing check needs one handshake. Telling a wrong rejection value from the honest key
  stays a job for `mlkem-implicit-rejection`.
- `claims draft` makes fewer wrong suggestions: it no longer reads the description of one
  option as what the server does, and it reads "before TLS 1.0" and "only TLS 1.2 and TLS 1.3
  are enabled" right. It also finds "negotiates a hybrid with every client that offers one".
- `tls-server-library` tests the OpenSSL of servers in Alpine containers, on x86-64. They
  ended as "not checked" before. See
  [the pack](https://github.com/evkir/pqlatte/blob/main/docs/methodology/packs.md#tls-server-library).
- [Documentation against images](https://github.com/evkir/pqlatte/blob/main/docs/research/documentation-claims.md):
  what the documentation of popular servers says about TLS, checked on 30 of their images.

## 0.5.0 - 2026-12-26

Servers that begin in plain text can be tested, targets can be found, reports can be signed,
and claims can be drafted from documents.

- STARTTLS: name the protocol in the target, as in `smtp://mail.example.com` or
  `postgres://db.example.com:5432`. Also `imap`, `pop3`, `ftp`, `ldap` and `mysql`. Works
  with all TLS packs except `tls-key-share-checks`, and in claims. See
  [Scanning](https://github.com/evkir/pqlatte/blob/main/docs/methodology/scanning.md#servers-that-start-without-tls).
- `mysql://` needs a scope that allows `active`: MariaDB shuts out an address after 100
  handshakes without a login.
- `tls-server-library` finds the library of servers that start a process per connection,
  such as PostgreSQL and Dovecot.
- `tls-inventory` lists all TLS 1.3 suites with an OpenSSL that knows AES-CCM-8 suites. The
  list was cut short before.
- Text that a server sends before TLS cannot pass for output of OpenSSL.
- `pqlatte discover` finds the TLS, STARTTLS and SSH servers that the scope covers, and
  `pqlatte scan --found` tests them. See
  [Finding targets](https://github.com/evkir/pqlatte/blob/main/docs/methodology/scanning.md#finding-targets).
- `pqlatte keygen`, `sign` and `verify`: reports signed with Ed25519 and ML-DSA-65 together.
  `verify` also derives the verdicts again from the evidence, so a changed verdict is found
  even if the signer changed it. See
  [Signed reports](https://github.com/evkir/pqlatte/blob/main/docs/methodology/signing.md).
- `pqlatte claims draft` picks claims from a vendor's documents (PDF, Word, PowerPoint, Excel,
  OpenDocument text, CSV, HTML, Markdown, text) and suggests checks, by fixed rules and offline.
  `claims check` refuses the draft until you have reviewed it. See
  [Vendor claims](https://github.com/evkir/pqlatte/blob/main/docs/methodology/claims.md#drafting-the-file-from-documents).
- For pack authors: `AttackPack.starttls`, `AttackPack.activity_on`, and engines need a
  `starttls` attribute.

## 0.4.0 - 2026-12-24

A vendor's statements about a server can be tested one by one.

- `pqlatte claims check FILE` tests what a vendor claims. Each claim in the TOML file names
  one of six checks, for example `pq-by-default` or `pq-only`, and is `confirmed`, `refuted`,
  `inconclusive` or `not-testable`, with evidence. Text, JSON and HTML. See
  [Vendor claims](https://github.com/evkir/pqlatte/blob/main/docs/methodology/claims.md).
- `run_scan` and `plan_scan` take `only`, the packs wanted per target. `html_report.command`
  is now `Reproduction.command`.

## 0.3.0 - 2026-12-24

More servers get an answer. Verdicts of some servers differ from 0.2.0, see below.

- `tls-inventory` lists the TLS 1.3 groups a server accepts, post-quantum and classical
  (profile `tls1.3-groups`). They are in the CBOM and the classical summary too.
- A server without TLS 1.3 is `absent` in `tls-pq-negotiation`, not `inconclusive`. A client
  that a working server refuses is `absent` or `supported`, and the finding names the alert.
- `tls-inventory` no longer says "TLS 1.3: refused" for a server that takes only
  SecP384r1MLKEM1024 or pure ML-KEM, and `tls-x509` gets its certificate.
- FFDHE groups are reported by name. They were called "DH" and missing from the classical
  summary.
- PQLatte in [another project's lab](https://github.com/evkir/pqlatte/blob/main/docs/research/securagen-lab.md):
  142 of 144 answers right in the first run, 144 after fixing the bug it found.
- `tls-server-library` tests servers that run in a chroot, as HAProxy 3.5 does by
  itself. Before, they ended as "not checked". Needs sudo.

## 0.2.0 - 2026-12-24

The first release that can report `verified`.

- `tls-server-library` runs on a TLS server, finds the libcrypto that the server's process
  has loaded and tests the ML-KEM in that file. If the tests pass, each client that got
  this ML-KEM in a handshake is `verified`. Linux and shared OpenSSL only, and only when
  named with `-p`.
- An adapter for OpenSSL 3.5 and newer, `python -m pqlatte.adapters.openssl`: ML-KEM,
  ML-DSA and SLH-DSA without a harness of your own.
- The Wycheproof vectors for ML-KEM encapsulation, most of them malformed keys. Only
  `tls-server-library` uses them so far.
- The text output shows the checks of a pack that has both a verdict and checks.

`verified` covers ML-KEM in one file, not the whole server: see the
[limitations](https://github.com/evkir/pqlatte/blob/main/docs/methodology/limitations.md).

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
