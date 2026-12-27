# Reproduced bugs

These are published bugs of released software that PQLatte finds. **PQLatte has not found
a new vulnerability so far.** They show that the checks work, and the
[lab](../../lab/README.md) runs them again on every relevant change, next to a fixed
version that must pass.

| Bug | Affected | Found by | What the lab sees |
|---|---|---|---|
| [CVE-2026-2673](https://osv.dev/vulnerability/CVE-2026-2673) | OpenSSL 3.5.0 to 3.5.5, 3.6.0 and 3.6.1 | `tls-pq-negotiation` | 3.5.5 with a group list built from `DEFAULT` is `supported..negotiated`; 3.5.10 with the same list is `negotiated..negotiated` |
| [CVE-2026-10097](https://osv.dev/vulnerability/CVE-2026-10097) | wolfSSL 5.7.0 to 5.9.1, AVX2, ML-KEM-1024 | `mlkem-implicit-rejection`, `mlkem-wycheproof` | 23 changed ciphertexts give the original key, all in bytes 1537 to 1567; the C build of the same version passes |
| The same CVE, from outside | wolfSSL 5.7.0 to 5.9.1, AVX2, as a TLS **client** | `tls-client-rejection` | the client finishes the handshake after a ciphertext changed at byte 1544 or 1567 and aborts for the six probes below 1536; the C build of the same version, 5.9.6 and OpenSSL 3.5.10 abort for all eight |
| The same CVE, over SSH | wolfSSL 5.7.0 to 5.9.1, AVX2, under wolfSSH 1.6.0 as an SSH **client** | `ssh-client-rejection` | the client finishes the key exchange after a ciphertext changed at byte 1544 or 1567 of `mlkem1024nistp384-sha384` and aborts for the six probes below 1536; the C build of the same version and 5.9.6 abort for all eight |
| [RUSTSEC-2026-0290](https://rustsec.org/advisories/RUSTSEC-2026-0290.html) | pqc_kyber 0.7.1 with the `avx2` feature | `mlkem-implicit-rejection` | none of the 1088 changed ciphertexts gives the rejection key |
| [CVE-2026-24850](https://osv.dev/vulnerability/CVE-2026-24850) | RustCrypto ml-dsa 0.0.4 to 0.1.0-rc.3 | `mldsa-wycheproof` | a signature with a repeated hint is accepted |
| [GHSA-h37v-hp6w-2pp8](https://osv.dev/vulnerability/GHSA-h37v-hp6w-2pp8) | RustCrypto ml-dsa up to 0.1.0-rc.4 | `mldsa-wycheproof` | a valid signature is refused |
| Key shares used unchecked, no CVE known to us | wolfSSL 5.8.4 and 5.9.0 as TLS server | `tls-key-share-checks` | 5.8.4 uses ML-KEM keys that fail the modulus check and points off the curve; 5.9.0 still uses the points; 5.9.6 refuses both |

The affected versions of the first five are those of the linked advisories. The lab runs
one affected version of each.

CVE-2026-10097 appears three times on purpose. The first row is the library test, which
needs the library and a harness around it. The second and third are the same bug seen
through a TLS handshake and an SSH key exchange against a client that uses it, with no
access to its code, no certificate and no host key it has to trust, which is what reaches a
client that ships as a binary. The wire sees less: it shows that the changed ciphertext was
taken, not which key came out, so pqc_kyber's broken rejection (the row below) stays
invisible there.

## See for yourself

`make up` builds and starts the lab. Two of the libraries, each in a container:

<!-- run: lab, exit 4 -->
```console
$ pqlatte scan "harness:docker run --rm -i --network none pqlatte-lab/wolfssl:5.9.1-avx2" -p mlkem-implicit-rejection --peer 1024
harness:docker run --rm -i --network none pqlatte-lab/wolfssl:5.9.1-avx2	mlkem-implicit-rejection	failed	ML-KEM-1024: original key returned for 23 (bytes 1537..1567); implicit rejection broken
harness:docker run --rm -i --network none pqlatte-lab/wolfssl:5.9.1-avx2	mlkem-implicit-rejection	VULNERABLE	high: ML-KEM implicit rejection bypass (ML-KEM-1024)
```

<!-- run: lab, exit 4 -->
```console
$ pqlatte scan "sig-harness:docker run --rm -i --network none pqlatte-lab/ml-dsa:0.1.0-rc.3" -p mldsa-wycheproof --peer 65
sig-harness:docker run --rm -i --network none pqlatte-lab/ml-dsa:0.1.0-rc.3	mldsa-wycheproof	failed	ML-DSA-65: 1 badly encoded signature accepted (tcId 19); 1 valid signature refused (tcId 161); all 88 signing vectors passed
sig-harness:docker run --rm -i --network none pqlatte-lab/ml-dsa:0.1.0-rc.3	mldsa-wycheproof	VULNERABLE	medium: ML-DSA fails Wycheproof vectors (ML-DSA-65)
```

## What they teach

**Support is not use.** In CVE-2026-2673 the server is configured for ML-KEM and supports
it, and a client that starts with X25519 still gets classical key exchange. A scan with one
client that sends an ML-KEM key share sees nothing wrong. More on this in
[Supported, Not Negotiated](https://maseclab.com/research/supported-not-negotiated/).

**The version does not decide.** wolfSSL 5.9.1 is affected with AVX2 and not in C.

**Ask for the exact answer.** pqc_kyber returns a different key for every changed
ciphertext. A test that only checks for "not the original key" passes it.

## Not a real bug

The lab's `slh-dsa:0.2.0-weak` is RustCrypto's slh-dsa with one comparison that we
weakened ourselves. It exists to show that `slhdsa-checks` can fail.
