# Packs

What each built-in pack asks, how it finds out, what it calls a vulnerability and what it
leaves out. `pqlatte packs show NAME` prints versions, profiles and references.

| Pack | Target | Scope permission |
|---|---|---|
| [`tls-pq-negotiation`](#tls-pq-negotiation) | TLS 1.3 server | discovery |
| [`tls-key-share-checks`](#tls-key-share-checks) | TLS 1.3 server | active, only with `-p` |
| [`tls-server-library`](#tls-server-library) | TLS 1.3 server on this machine | discovery, only with `-p` |
| [`tls-x509`](#tls-x509) | TLS 1.2 or 1.3 server | discovery |
| [`tls-inventory`](#tls-inventory) | SSL 3.0 to TLS 1.3 server | discovery |
| [`ssh-pq-kex`](#ssh-pq-kex) | SSH server | discovery |
| [`ssh-inventory`](#ssh-inventory) | SSH server | discovery |
| [`mlkem-implicit-rejection`](#mlkem-implicit-rejection) | ML-KEM or Kyber library | none, local |
| [`mlkem-wycheproof`](#mlkem-wycheproof) | ML-KEM library | none, local |
| [`mldsa-wycheproof`](#mldsa-wycheproof) | ML-DSA library | none, local |
| [`slhdsa-checks`](#slhdsa-checks) | SLH-DSA library | none, local |

## tls-pq-negotiation

**Question.** Does each client end up on an ML-KEM group?

**Method.** One connection offers post-quantum groups only and shows whether the server
can do it. Then each client is replayed with its own group order and key shares: Chrome,
Firefox, three Go versions, OpenSSL and Java, and three made-up orders that no default
client covers.

A client that the server refuses did not get post-quantum either: it is
`absent` or `supported`, by what the server can do, and the report names the alert. Some
servers close the connection without one. That counts as a refusal only if it happens twice
and a client that offered ML-KEM next to a classical group got its connection.

If the server refuses every one of these connections, that proves nothing by itself. Then
it has to say that it lacks TLS 1.3, or answer one TLS 1.2 connection, before it counts as
`absent`.

**Vulnerabilities.** None. The result is a [verdict range](../architecture/evidence-and-verdicts.md).

**Not checked.** Only the group order and key shares are the client's
(`src/pqlatte/clients.py`). The rest of the ClientHello is OpenSSL's, so a server that
reacts to JA3 or JA4 fingerprints may answer the real product differently. The Chrome, Go
and OpenSSL offers are tested against recorded ClientHellos; Firefox and Java were read
from release sources. Safari is missing, and so is OpenSSL 4.x, whose default list has an
SM2 hybrid that the 3.5 engine cannot send.

## tls-key-share-checks

**Question.** Does the server refuse a malformed hybrid key share?

**Method.** tlsfuzzer's `test-tls13-mlkem.py` sends ML-KEM keys with coefficients of q or
more, points off the curve, and shares one byte too short or too long. tlsfuzzer fails a
server for any answer but a fatal `illegal_parameter`. The pack splits that: going on
with an invalid key is a failure, and refusing it with another alert, or taking a valid
point in a forbidden encoding, is a remark. A group is judged only if a normal handshake
with it works before and after.

| Vulnerability | Severity |
|---|---|
| invalid classical share used (point off the curve, all-zero X25519) | medium |
| ML-KEM key used that fails the modulus check of FIPS 203 | low |
| share of the wrong length used | low |

**Not checked.** 4 coefficients per group are tried, not all of them. The server must use
TLS 1.3 middlebox compatibility mode. A pass means these probes were refused, not that
the implementation is correct.

**Setup.** In the [container image](container.md) there is nothing to do. tlsfuzzer is GPLv2 and
not part of the package on PyPI. `$PQLATTE_TLSFUZZER` is the
command that starts the script, for example the lab's image:

```bash
make build
export PQLATTE_TLSFUZZER="docker run --rm --network host pqlatte-lab/tlsfuzzer:51aad6e"
pqlatte scan 127.0.0.1:14441 -p tls-key-share-checks -s lab/scope.toml
```

The image adds IPv6 and SNI through a small wrapper (`lab/tlsfuzzer/wrapper.py`). It does
not change how key shares are built.

## tls-server-library

**Question.** Is the ML-KEM that this server negotiates also computed correctly?

**Method.** The pack runs on the server. It opens a connection, sends the first three
bytes of a TLS record and looks in `/proc` for the process at the other end. The memory
map of that process names the libcrypto file it has loaded. After the handshakes of
[`tls-pq-negotiation`](#tls-pq-negotiation), a copy of that file is tested for each ML-KEM
parameter set that a client got:

- encapsulation, which is what a TLS server does with a client's key: 261 to 269
  Wycheproof vectors, most of them malformed keys that must be refused,
- key generation and decapsulation, the client's side: the vectors of
  [`mlkem-wycheproof`](#mlkem-wycheproof),
- the exact rejection key after a change in every ciphertext byte, as in
  [`mlkem-implicit-rejection`](#mlkem-implicit-rejection).

If all pass, each client that got this parameter set is `verified`, with the SHA-256 of the
file as evidence. Then the process is looked up again: if its library has changed, or if
anything on the way is not certain, the verdict stays `negotiated` and the report says why.

A container with Alpine runs a libcrypto built for musl. On an x86-64 machine with glibc the
unchanged file is loaded all the same: a small library under musl's name passes its calls on
to glibc. So the ML-KEM code is the server's own, but memory and locks come from this
machine's C library, and the report says so. For three such files the 4,886 answers to
the same requests were identical on real musl. On 64-bit Arm this is not done, because locks
have different sizes in musl and glibc, and the file ends as "not checked".

| Vulnerability | Severity |
|---|---|
| the loaded library fails a check | medium |
| it only takes malformed encapsulation keys | low |

In TLS a server only encapsulates, with a new key each time. A failed decapsulation or
rejection check is therefore not an attack on this server. It matters to any program that
decapsulates with a long-lived key through the same file.

**Not checked.** These end as "not checked":

- programs without a shared OpenSSL: Go, Rust, Java, static builds, other TLS libraries,
- a server that uses an OpenSSL provider module or engine,
- a library built for a C library other than this machine's, except for musl on x86-64,
- a published container port, which belongs to Docker's proxy: scan the container's own
  address,
- a file that was replaced since the server started. That one is worth a look of its own:
  the server still runs the old code.

A TLS library compiled into the program next to a loaded OpenSSL would not be noticed.

**Setup.** Linux only. To see another user's process, run it with sudo:

```bash
sudo env PQLATTE_OPENSSL="$PQLATTE_OPENSSL" "$(command -v pqlatte)" \
  scan 127.0.0.1:443 -p tls-server-library -s scope.toml
```

The library is code from the server, so it never runs as root: under sudo it gets the
rights of the user who called sudo.

## tls-client-rejection

**Question.** Does a TLS client reject an ML-KEM ciphertext that cannot re-encrypt to itself?

**Method.** This pack listens instead of connecting, because in TLS 1.3 the client is the
peer that decapsulates. The target is `client:<address>:<port>` and the client under test
connects to it, once for a control handshake and once per probe. A probe flips the lowest bit
of one coefficient of `c2`, the compressed tail of the ciphertext: the step is `q/2**dv`, well
inside the `q/4` the message decoder tolerates, so the decrypted message does not change and a
client that skips the re-encryption check still reaches the honest key. A correct client
derives `J(z‖c)` for the changed ciphertext instead and cannot read the server flight.

No certificate has to be trusted. The answer is whether the client's next record decrypts
under the handshake key the server derived, which it does even when the client is only
complaining about the throwaway certificate.

**Vulnerabilities.** A client that reads the flight after a probe: high. That is the shape of
CVE-2026-10097, where wolfSSL 5.7.0 to 5.9.1 built with AVX2 compares 1536 of the 1568
ML-KEM-1024 ciphertext bytes, so probes run to the last coefficient of `c2`.

**Not checked.** Only clients whose first ClientHello carries an ML-KEM key share for the
group being tested, and only the accepted case: a client that answers a changed ciphertext
with a key of its own aborts exactly like a correct one, which only
[mlkem-implicit-rejection](#mlkem-implicit-rejection) separates. Nothing is retried, so a
client that stops connecting, or stays connected and says nothing until the timeout, leaves
the check unclear rather than passed. The scope file has
to allow the address the pack binds; it cannot name the client in advance.

## tls-x509

**Question.** Which certificates does the server send, and is any of them weak?

**Method.** One connection each for an RSA, an elliptic curve and an ML-DSA client,
because a server with several certificates picks one by the signature algorithms it is
offered. For each certificate: key type and size, signature algorithm, validity and the
link to its issuer. The chain is called classical, partly or fully post-quantum.

| Vulnerability | Severity |
|---|---|
| key below 112 bits of security (RSA under 2048 bits, curves under 224) | medium |
| signature with SHA-1, MD5 or MD2 | medium |
| outside its validity period | low |

A chain can pass and be classical: RSA-2048 is sound today, and NIST IR 8547 deprecates
RSA, ECDSA and EdDSA signatures after 2030.

**Not checked.** Whether a root is trusted, revocation, and certificates the server does
not send, the root included. OpenSSL has no usable SLH-DSA offer for TLS, so an SLH-DSA
server key is not found. A composite or other unknown algorithm is shown by its OID and
does not pass.

## tls-inventory

**Question.** Which protocol versions, cipher suites and TLS 1.3 key-exchange groups does
the server accept?

**Method.** For each version the pack offers every suite it knows, notes the server's
choice, offers the rest, and goes on until the server refuses. That is one connection per
accepted suite and one more per version, or two if the server closes without an alert. The profile `tls1.3-groups` does the same with
all 19 groups that OpenSSL 3.5 knows, six of them post-quantum. At the default limit of 60 connections a minute,
a server with many suites takes minutes.

| Vulnerability | Severity |
|---|---|
| suite without encryption | high |
| suite without server authentication | high; low on `smtp://`, except port 587 |
| RC4 or a 64-bit block cipher | medium |
| SSL 3.0, TLS 1.0 or TLS 1.1 accepted | low |

RSA key transport is a remark.

Mail servers encrypt to each other without checking certificates
([RFC 7435](https://www.rfc-editor.org/rfc/rfc7435)), so a suite without authentication
takes little from them, and Postfix accepts such suites by default. Mail programs do check
certificates, and port 587 is theirs.

**Not checked.** What the client cannot offer. If your OpenSSL lacks SSL 3.0, RC4 or
3DES, the pack says "not checked" for them. OpenSSL can never offer static ECDH, PSK, SRP,
GOST, export, single-DES or Camellia-GCM suites here, and the evidence says so. The first of them
matters: `rabbitmq:4` accepts static ECDH by default. SSL 2.0 and the size of DHE groups are
not checked either.

## ssh-pq-kex

**Question.** Do real SSH clients end up on a post-quantum key exchange?

**Method.** One connection with post-quantum key exchanges only, then one with the order
of OpenSSH 9.9 and newer (ML-KEM first) and one with the order of 9.0 to 9.8 (sntrup761
only). In SSH the client's order decides, so a server that dropped sntrup761 sends older
clients back to classical:

<!-- run: lab, exit 0 -->
```console
$ pqlatte scan 127.0.0.1:12223 -p ssh-pq-kex -s lab/scope.toml
127.0.0.1:12223	ssh-pq-kex	supported..negotiated	mlkem-first=negotiated,sntrup-first=supported
127.0.0.1:12223	classical	ECC	key exchange: curve25519-sha256
```

**Vulnerabilities.** None. The result is a verdict range.

**Not checked.** Clients other than OpenSSH. sntrup761 counts as post-quantum here but is
not a NIST algorithm, so a policy that demands FIPS 203 needs more than `negotiated`.

**Your address can get blocked.** Both SSH packs end each connection after the key
exchange, through a relay on loopback, and never log in. OpenSSH 9.8 and newer still
counts that (`PerSourcePenalties`) and blocks an address for a while if there are too
many. The default limit of 60 connections a minute stays below its default threshold. If
a server blocks you anyway, the pack fails with that reason. With `GSSAPIKeyExchange yes`,
which some distributions add to OpenSSH, each connection counts as a failed login. On Ubuntu
26.04 that blocked us after four connections, at the default limit.

## ssh-inventory

**Question.** Which key exchanges, host keys, ciphers and MACs does the server offer?

**Method.** It reads the lists a server sends before anything is agreed, then makes one
key exchange per kind of host key to learn the size of RSA keys.

| Vulnerability | Severity |
|---|---|
| key exchange that RFC 9142 advises against (SHA-1, 1024-bit groups) | medium |
| RSA host key under 2048 bits, `ssh-dss`, or `ssh-rsa` (signs with SHA-1) | medium |
| RC4, a 64-bit block cipher or no encryption | medium |
| MD5-based MAC or none | low |

A name the pack does not know, or a host key it did not receive, does not pass. An `ssh`
built without OpenSSL cannot check RSA and ECDSA host keys, and OpenSSH 10 cannot ask for an
`ssh-dss` key. The evidence names the keys that were not asked for.

## ssh-client-rejection

**Question.** Does an SSH client reject an ML-KEM ciphertext that cannot re-encrypt to itself?

**Method.** The hybrid key exchanges of [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html)
have the server encapsulate, so in SSH too the client is the peer that decapsulates. The pack
listens on `client:<address>:<port>` and answers one control key exchange and one per probe,
with the same `c2` probes as
[tls-client-rejection](#tls-client-rejection). The shared secret goes into the exchange hash
the server signs, so a correct client derives `J(z‖c)`, computes a different hash and refuses
the signature. A client that skipped the re-encryption check agrees with the server and sends
its first encrypted packet.

The host key is thrown away and never has to be trusted for a correct client to abort, but an
untrusted host key makes it abort too, which is why the control exchange comes first: if that
does not finish, nothing is claimed. The engine speaks `ssh-ed25519` and
`ecdsa-sha2-nistp256`, `aes256-gcm@openssh.com` and `aes256-ctr` with `hmac-sha2-256`
(Dropbear ships without GCM), and the three key exchanges of RFC 10042. The client's own
order decides each choice, as RFC 4253 section 7.1 says.

**Vulnerabilities.** A client that sends an encrypted packet after a probe: high. Same shape
as [tls-client-rejection](#tls-client-rejection), and the same CVE-2026-10097 reaches it
through `mlkem1024nistp384-sha384`, the only one of the three that uses ML-KEM-1024.

**Not checked.** Only the accepted case, as with the TLS pack: a client that answers with a
key of its own aborts exactly like a correct one, and only
[mlkem-implicit-rejection](#mlkem-implicit-rejection) separates those. Only clients that
offer the key exchange under test and accept one of the host key algorithms above. Nothing is
retried, so a client that stops connecting leaves the check unclear rather than passed.

## mlkem-implicit-rejection

**Question.** Does a changed ciphertext always give the rejection key?

**Method.** Key pair and ciphertext come from fixed seeds. Then one bit is flipped at
every byte of the ciphertext in turn, and each answer must equal the exact key of FIPS
203, `J(z‖c)`, or of Kyber round 3, `KDF(z‖H(c))`. Asking only for "a different key"
would miss a library that skips rejection and returns another wrong value.

**Vulnerabilities.** Another key: high. Always an error instead of a key: low. That breaks
FIPS 203 and tells the caller that the ciphertext was changed, but gives away no key.

**Not checked.** One bit per byte with one key pair, not every possible change. Over the
network only part of this is visible, and only against a client: see
[tls-client-rejection](#tls-client-rejection). A library harness is still what separates a
wrong rejection key from the honest one.

## mlkem-wycheproof

**Question.** Does the library pass all Wycheproof vectors for ML-KEM?

**Method.** 200, 201 and 202 vectors for ML-KEM-512, 768 and 1024: key generation from a
seed, decapsulation of valid and changed ciphertexts, refusal of wrong lengths.

**Vulnerabilities.** High if a vector for implicit rejection fails, else medium.

**Not checked.** Encapsulation. Kyber round 3 libraries: the vectors do not apply.

## mldsa-wycheproof

**Question.** Does the library accept every valid and refuse every invalid ML-DSA
signature, and are its own keys and signatures exact?

**Method.** 180, 210 and 241 verification vectors and 78, 88 and 79 signing vectors for
ML-DSA-44, 65 and 87.

**Vulnerabilities.** High for accepting an invalid signature. Medium for accepting only a
second encoding of a genuine signature, for refusing a valid one, or for a wrong key or
signature.

**Not checked.** Vectors that give only the hash mu, HashML-DSA, private keys in expanded
form, how a library draws its randomness, and timing.

## slhdsa-checks

**Question.** Does the library pass NIST's vectors, and does it verify every part of a
signature?

**Method.** For each of the 12 parameter sets, 7 verification and 4 signing vectors
selected from NIST's ACVP files for FIPS 205. Then one bit is flipped in each of the 491
to 1558 hash values of a valid signature, and every such signature must be refused.

The second part finds what the vectors miss. The lab has a verifier that we broke on
purpose: it compares one byte of the root instead of all of them. It passes all 84
verification vectors. The bit flips catch it in 11 of 12 sets; a changed signature still
gets through one time in 256, so a single set can be lucky.

**Vulnerabilities.** High for accepting an invalid or changed signature. Medium for
accepting only a signature with bytes after its end, for refusing a valid one, or for a
wrong key or signature. We know of no released library that fails.

**Not checked.** HashSLH-DSA, the limit of 255 bytes on contexts, how a library draws its
randomness, fault attacks and timing.

## OpenSSL

The adapter loads a libcrypto of version 3.5 or newer in a separate process:

```bash
export PQLATTE_LIBCRYPTO=/opt/openssl/lib/libcrypto.so.3   # or let it find the system's
pqlatte scan "harness:python -m pqlatte.adapters.openssl kem"
pqlatte scan "sig-harness:python -m pqlatte.adapters.openssl sig" --timeout 60
```

It uses OpenSSL's built-in default provider. A provider module, such as the FIPS one, is
other code and is not tested. An empty seed is refused by the adapter: OpenSSL takes it
for "no seed given" and draws a random key.

## liboqs

The adapter loads the shared library in a separate process:

```bash
export PQLATTE_LIBOQS=/usr/local/lib/liboqs.so   # or let it find the system's
pqlatte scan "harness:python -m pqlatte.adapters.liboqs kem"
pqlatte scan "sig-harness:python -m pqlatte.adapters.liboqs sig"
```

liboqs takes keys and ciphertexts without a length, so the adapter checks those lengths
itself. A pass on a vector with a wrong key or ciphertext length says nothing about
liboqs.
