# Do real clients reject a changed ML-KEM ciphertext?

**Measured on 2026-12-27** with PQLatte after 0.5.0, on x86-64, with
[`tls-client-rejection`](../methodology/packs.md#tls-client-rejection) and
[`ssh-client-rejection`](../methodology/packs.md#ssh-client-rejection). Nine client
families, each given one honest handshake and then eight handshakes whose ML-KEM
ciphertext has one bit of `c2` flipped. FIPS 203 says a client must notice that such a
ciphertext cannot re-encrypt to itself and derive `J(z‖c)` instead of the honest key, which
means the handshake cannot finish.

**Result.** Every current client rejected all eight. The only one that accepts a changed
ciphertext is the build already known to be affected by
[CVE-2026-10097](https://osv.dev/vulnerability/CVE-2026-10097): wolfSSL 5.9.1 compiled with
AVX2, whether it is used through TLS or through wolfSSH. **No new vulnerability was found.**

Nothing here is read from a version number. Each line is one run of handshakes against the
client itself, so it also answers a question a version cannot: whether the build in front of
you does the check.

## TLS clients

All on `X25519MLKEM768`, except the wolfSSL rows. Go, Node.js and OpenSSL were told to offer
only this group. Java was run both ways, with the same result; Chromium and rustls ran with
their own defaults.

| Client | Version | ML-KEM from | Result |
|---|---|---|---|
| Chromium | 159.0.8154.112 | BoringSSL | all 8 rejected |
| Go `crypto/tls` | go1.25.14 | Go standard library | all 8 rejected |
| Node.js | 24.24.0 | OpenSSL 3.5.10 | all 8 rejected |
| Java `SunJSSE` | Temurin 25.0.5.1+2 (LTS) | the JDK itself | all 8 rejected |
| rustls | 0.23.49 | aws-lc-rs 1.20.0 | all 8 rejected |
| OpenSSL `s_client` | 3.5.10 | OpenSSL | all 8 rejected |
| wolfSSL example client | 5.9.1, `--enable-intelasm` | wolfCrypt, AVX2 | **2 accepted**, at bytes 1544 and 1567 |
| wolfSSL example client | 5.9.1, generic C | wolfCrypt | all 8 rejected |
| wolfSSL example client | 5.9.6, `--enable-intelasm` | wolfCrypt, AVX2 | all 8 rejected |

The wolfSSL rows use `SecP384r1MLKEM1024`, because CVE-2026-10097 is in the ML-KEM-1024
comparison; on ML-KEM-768 that build rejects everything too.

Chromium is worth a note of its own: it never trusted the certificate the pack generates and
said so with an alert, but it sent that alert **encrypted under the key we chose**, which is
all the check needs. No trusted certificate is required to ask this question. It is also the
one client that was not run through the pack: a script gave each page load a listener of its
own and called the pack's TLS engine with the same control and the same eight positions.

## SSH clients

All on `mlkem768x25519-sha256`, except the wolfSSH rows. OpenSSH and Dropbear share the origin
of their ML-KEM code, so their two rows are not two independent implementations.

| Client | Version | ML-KEM from | Result |
|---|---|---|---|
| OpenSSH | 10.6p2 | libcrux, in the copy OpenSSH ships | all 8 rejected |
| Go `x/crypto/ssh` | 0.46.0 | Go standard library | all 8 rejected |
| Dropbear | 2026.95 | libcrux, in the copy Dropbear ships | all 8 rejected |
| wolfSSH on wolfSSL 5.9.1 AVX2 | 1.6.0 | wolfCrypt, AVX2 | **2 accepted**, at bytes 1544 and 1567 |
| wolfSSH on wolfSSL 5.9.1 C | 1.6.0 | wolfCrypt | all 8 rejected |
| wolfSSH on wolfSSL 5.9.6 | 1.6.0 | wolfCrypt, AVX2 | all 8 rejected |

The wolfSSH rows use `mlkem1024nistp384-sha384`, the one key exchange of RFC 10042 that
carries an ML-KEM-1024 ciphertext. The boundary is the same 1536 bytes as in the library and
in TLS: the same wolfCrypt comparison is behind all three.

## What this run does not cover

- **Firefox (NSS), Safari, PuTTY, libssh, GnuTLS and the mobile SDKs are not here.** The
  sandbox this ran in reaches only a fixed list of hosts. Ready builds of them were not
  available there, and we did not build them from source. Their absence is a gap in this
  measurement, not a finding.
- **Only the accepted case is visible.** A client that answers a changed ciphertext with a
  key of its own, rather than the honest one, aborts exactly like a correct client. Telling
  those apart needs the library and
  [`mlkem-implicit-rejection`](../methodology/packs.md#mlkem-implicit-rejection).
- **One ML-KEM level per client**, apart from wolfSSL and wolfSSH 5.9.1 with AVX2. A client
  could behave differently on another level, as those two do.
- Eight probes, not every byte. They are spread over `c2` from its first coefficient to its
  last, which is what reaches the tail wolfSSL AVX2 leaves out of its comparison.

## Reproducing it

The three wolfSSL and three wolfSSH builds are in the [lab](../../lab/README.md) with their
expected answers, so `make up && make verify` reruns those six. The other clients were run by
hand: Node.js and Java from their Docker images, Go and rustls as small programs built for
this, Dropbear built from its source, Chromium as Playwright ships it. OpenSSL and OpenSSH
come from the lab. Each connects nine times to the pack:

```bash
pqlatte scan client:127.0.0.1:4433 --scope scope.toml \
  -p tls-client-rejection --peer X25519MLKEM768
```

and for SSH:

```bash
pqlatte scan client:127.0.0.1:2222 --scope scope.toml \
  -p ssh-client-rejection --peer mlkem768x25519-sha256
```

Both packs are opt-in and active: they hand the client a ciphertext changed on purpose, and
the scope file has to allow the address they bind.
