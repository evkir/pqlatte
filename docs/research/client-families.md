# Do real clients reject a changed ML-KEM ciphertext?

**Measured on 2026-12-27, extended on 2026-12-29** with the packs of PQLatte 0.8.1
([`tls-client-rejection`](../methodology/packs.md#tls-client-rejection) and
[`ssh-client-rejection`](../methodology/packs.md#ssh-client-rejection)), on x86-64. Thirteen
client families, each given one honest handshake and then eight handshakes whose ML-KEM
ciphertext has one bit of `c2` flipped. FIPS 203 says a client must notice that such a
ciphertext cannot re-encrypt to itself and derive `J(z‖c)` instead of the honest key, which
means the handshake cannot finish.

The short version is on the web: [One Flipped Bit](https://maseclab.com/research/mlkem-client-rejection/).

**Result.** Every current client rejected all eight. The only one that accepts a changed
ciphertext is the build already known to be affected by
[CVE-2026-10097](https://osv.dev/vulnerability/CVE-2026-10097): wolfSSL 5.9.1 compiled with
AVX2, whether it is used through TLS or through wolfSSH. **No new vulnerability was found.**

Nothing here is read from a version number. Each line is one run of handshakes against the
client itself, so it also answers a question a version cannot: whether the build in front of
you does the check.

**Every row of the TLS table was measured again on 2026-12-29.** Up to 0.8.0 the TLS pack counted
a client that went silent as one that had refused, so the first results could have been wrong.
They were not: none of these clients went silent. See [An honest handshake before every
changed one](#an-honest-handshake-before-every-changed-one). The SSH pack never had this
mistake, and the SSH rows of 2026-12-27 were not measured again.

## TLS clients

All on `X25519MLKEM768`, except the wolfSSL rows. NSS and GnuTLS were asked on
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024` as well, with the same result. Go, Node.js, OpenSSL 3.5,
NSS and GnuTLS were told to offer only the group under test. Java was run both ways, with the same
result; Chromium, Firefox, rustls and OpenSSL 4.0 ran with their own defaults.

| Client | Version | ML-KEM from | Result |
|---|---|---|---|
| Chromium | 159.0.8154.112 | BoringSSL | all 8 rejected |
| Firefox | 162.0 | NSS 3.134, the copy Firefox ships | all 8 rejected |
| NSS `tstclnt` | 3.134 | NSS | all 8 rejected |
| GnuTLS `gnutls-cli` | 3.8.14 | leancrypto 1.9.1 | all 8 rejected |
| Go `crypto/tls` | go1.25.14 | Go standard library | all 8 rejected |
| Node.js | 24.24.0 | OpenSSL 3.5.10 | all 8 rejected |
| Java `SunJSSE` | Temurin 25.0.5.1+2 (LTS) | the JDK itself | all 8 rejected |
| rustls | 0.23.49 | aws-lc-rs 1.20.0 | all 8 rejected |
| OpenSSL `s_client` | 3.5.10 | OpenSSL | all 8 rejected |
| OpenSSL `s_client` | 4.0.3 | OpenSSL | all 8 rejected |
| wolfSSL example client | 5.9.1, `--enable-intelasm` | wolfCrypt, AVX2 | **2 accepted**, at bytes 1544 and 1567 |
| wolfSSL example client | 5.9.1, generic C | wolfCrypt | all 8 rejected |
| wolfSSL example client | 5.9.6, `--enable-intelasm` | wolfCrypt, AVX2 | all 8 rejected |

The wolfSSL rows use `SecP384r1MLKEM1024`, because CVE-2026-10097 is in the ML-KEM-1024
comparison; on ML-KEM-768 that build rejects everything too.

Chromium is worth a note of its own: it never trusted the certificate the pack generates and
said so with an alert, but it sent that alert **encrypted under the key we chose**, which is
all the check needs. No trusted certificate is required to ask this question. Firefox does the same.
Chromium and OpenSSL 4.0 are the two clients that were not run through the pack: a script called
the pack's TLS engine with the same eight positions.

**GnuTLS does not offer ML-KEM by default.** The groups have to be added to the priority
string, and the library has to be built with leancrypto. The packages of Ubuntu 26.04
and 27.04 do not depend on leancrypto, so we built GnuTLS and leancrypto from their release tags.

## SSH clients

All on `mlkem768x25519-sha256`, except the wolfSSH rows. PuTTY and libssh were asked on
`mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` as well, with the same result. OpenSSH and
Dropbear share the origin of their ML-KEM code, so their two rows are not two independent
implementations. libssh has none of its own in this build: it calls OpenSSL.

| Client | Version | ML-KEM from | Result |
|---|---|---|---|
| OpenSSH | 10.6p2 | libcrux, in the copy OpenSSH ships | all 8 rejected |
| PuTTY `plink` | 0.85 | PuTTY itself | all 8 rejected |
| libssh example client | 0.12.2 | OpenSSL 4.0.3 | all 8 rejected |
| Go `x/crypto/ssh` | 0.46.0 | Go standard library | all 8 rejected |
| Dropbear | 2026.95 | libcrux, in the copy Dropbear ships | all 8 rejected |
| wolfSSH on wolfSSL 5.9.1 AVX2 | 1.6.0 | wolfCrypt, AVX2 | **2 accepted**, at bytes 1544 and 1567 |
| wolfSSH on wolfSSL 5.9.1 C | 1.6.0 | wolfCrypt | all 8 rejected |
| wolfSSH on wolfSSL 5.9.6 | 1.6.0 | wolfCrypt, AVX2 | all 8 rejected |

The wolfSSH rows use `mlkem1024nistp384-sha384`, the one key exchange of RFC 10042 that
carries an ML-KEM-1024 ciphertext. The boundary is the same 1536 bytes as in the library and
in TLS: the same wolfCrypt comparison is behind all three.

## An honest handshake before every changed one

The packs send one honest handshake first and then only changed ones. A client that breaks off
now and then for a reason of its own would look as if it had rejected them, and a browser
opens connections nobody asked for. So the new clients and the TLS clients of the first run,
without the two healthy builds of wolfSSL, were also asked in turn: honest, changed, honest,
changed, eight of each. PuTTY, libssh, NSS and GnuTLS were asked this way on all three
mechanisms.

**Every honest handshake finished, and every changed one was refused**, except by wolfSSL 5.9.1
with AVX2, which took 2 of 8 as it does with the pack. What the refusal looked like:

| Client | After a changed ciphertext |
|---|---|
| Chromium, Firefox, NSS, GnuTLS, Go, Java, rustls | a record that does not decrypt under our key |
| Node.js, OpenSSL 3.5 and 4.0 | an alert that is not encrypted |
| PuTTY, libssh | closes the connection |

`tools/client_control.py` does this for any client that a command can start.

## What this run does not cover

- **Safari, Schannel, the TLS of Apple's systems and the mobile SDKs are not here.** Those of
  Apple and Microsoft do not run on Linux, and the mobile SDKs were not tried.
  Their absence is a gap in this measurement, not a finding.
- **One build of each client**, on x86-64. Another build of the same version can use other code for
  ML-KEM, as wolfSSL shows: with AVX2 it fails, in C it does not.
- **Only the accepted case is visible.** A client that answers a changed ciphertext with a
  key of its own, rather than the honest one, aborts exactly like a correct client. Telling
  those apart needs the library and
  [`mlkem-implicit-rejection`](../methodology/packs.md#mlkem-implicit-rejection).
- **One ML-KEM level per client**, apart from NSS, GnuTLS, PuTTY, libssh, and wolfSSL and wolfSSH
  on 5.9.1 with AVX2. A client could behave differently on another level, as those last two do.
- Eight probes, not every byte. They are spread over `c2` from its first coefficient to its
  last, which is what reaches the tail wolfSSL AVX2 leaves out of its comparison.

## Reproducing it

The three wolfSSL and three wolfSSH builds are in the [lab](../../lab/README.md) with their
expected answers, so `make up && make verify` reruns those six. The other clients were run by
hand: Node.js and Java from their Docker images, Go and rustls as small programs built for
this, Dropbear built from its source, Chromium as Playwright ships it. OpenSSL and OpenSSH
come from the lab. Firefox is the package of conda-forge, PuTTY, NSS and OpenSSL 4.0 are the
packages of Ubuntu 27.04, still in development, and libssh was built from its release tag. Each
connects nine times to the pack:

```bash
pqlatte scan client:127.0.0.1:4433 --scope scope.toml \
  -p tls-client-rejection --peer X25519MLKEM768
```

and for SSH:

```bash
pqlatte scan client:127.0.0.1:2222 --scope scope.toml \
  -p ssh-client-rejection --peer mlkem768x25519-sha256
```

In turn with honest handshakes, here with PuTTY:

```bash
python tools/client_control.py ssh mlkem768x25519-sha256 -- \
  sh -c 'echo y | plink -P {port} user@127.0.0.1 true'
```

Both packs are opt-in and active: they hand the client a ciphertext changed on purpose, and
the scope file has to allow the address they bind.
