# Writing a harness

A harness is a small program that connects one library to PQLatte. It reads a request
per line from standard input and writes an answer per line to standard output. It can
be written in any language.

| To copy from | Language | Library | Covers |
|---|---|---|---|
| [`examples/harness/pyca_harness.py`](../../examples/harness/pyca_harness.py) | Python | pyca/cryptography | ML-KEM-768 and 1024 without encapsulation, ML-DSA without signing |
| [`lab/kem-wolfssl/harness.c`](../../lab/kem-wolfssl/harness.c) | C | wolfSSL | ML-KEM, `bench` |
| [`lab/sig-ml-dsa/src/main.rs`](../../lab/sig-ml-dsa/src/main.rs) | Rust | RustCrypto ml-dsa | ML-DSA, `bench` |
| [`src/pqlatte/adapters/openssl.py`](../../src/pqlatte/adapters/openssl.py) | Python, ctypes | OpenSSL 3.5 or newer | everything |
| [`src/pqlatte/adapters/liboqs.py`](../../src/pqlatte/adapters/liboqs.py) | Python, ctypes | liboqs | everything |

OpenSSL and liboqs need no harness of yours: use those adapters.

## Rules for every line

- Byte strings are lower case hex. In the signature protocol an empty one is `-`.
- An answer is `ok` and its values, or `err` and a reason.
- Flush after every line. PQLatte waits for the answer before it sends the next request.
- Print nothing else on standard output. Standard error is ignored.
- Exit when standard input ends.

**`err` has a meaning.** In the signature protocol `err unsupported` says the library
has no such function: PQLatte reports "not checked". Any other `err` says the library
looked at the input and refused it, which is the right answer to a malformed input and
the wrong one to a valid input. The KEM protocol has no such distinction: a parameter
set that cannot do an honest exchange is "not checked". After one, `err` for a changed
ciphertext of the right length is a failure, because FIPS 203 wants a key there.

## KEM: `pqlatte-kem-harness/1`

Target `harness:<command>`. Levels are `512`, `768` and `1024`.

| Request | Answer |
|---|---|
| `hello` | `pqlatte-kem-harness/1 scheme=<ml-kem or kyber-r3> impl=<name>`, without `ok` |
| `keygen <level> <seed>` | `ok <ek> <dk>`; the seed is 64 bytes, `d` then `z` |
| `encaps <level> <ek> <m>` | `ok <c> <k>`; `m` is the 32 bytes of randomness |
| `decaps <level> <dk> <c>` | `ok <k>` |

`mlkem-implicit-rejection` reads `z` from the end of `dk`, so there `dk` must be the
expanded key of FIPS 203. `mlkem-wycheproof` hands `dk` back unread, so any form works;
the Python example uses the seed.

## Signatures: `pqlatte-sig-harness/1`

Target `sig-harness:<command>`.

| Request | Answer |
|---|---|
| `hello` | `pqlatte-sig-harness/1 scheme=<ml-dsa, slh-dsa or both with a comma> impl=<name>`, without `ok` |
| `keygen <set> <seed>` | `ok <pk> <sk>`; `sk` in any form the harness takes back |
| `sign <set> <sk> <msg> <ctx> <rnd>` | `ok <sig>` |
| `verify <set> <pk> <msg> <ctx> <sig>` | `ok 01` if valid, `ok 00` if not |

| Scheme | Sets | Seed | `rnd` |
|---|---|---|---|
| ML-DSA | `44`, `65`, `87` | 32 bytes | 32 bytes, zeros for deterministic signing |
| SLH-DSA | `SHA2-128s` to `SHAKE-256f` | `SK.seed`, `SK.prf`, `PK.seed` | n bytes, empty for deterministic signing |

## Speed: `bench`

Optional, in both protocols. `bench <count> <request>` runs the request `count` times,
1 to 1000, and answers

```
ok <cpu us> <wall us> <peak KiB> <ns> <ns> ...
```

with one time per run. Measure only the library's work, not the hex. Peak memory is 0
if unknown. Without `bench`, `pqlatte bench` reports the library as not measured.

## Try it by hand

<!-- run: exit 0 -->
```console
$ echo hello | python examples/harness/pyca_harness.py kem
pqlatte-kem-harness/1 scheme=ml-kem impl=pyca-cryptography-...
```

Then scan it. The library has no ML-KEM-512, and the report says so:

<!-- run: exit 0 -->
```console
$ pqlatte scan "harness:python examples/harness/pyca_harness.py kem" -p mlkem-wycheproof
harness:python examples/harness/pyca_harness.py kem	mlkem-wycheproof	passed	ML-KEM-512: not checked, harness refused: keygen: unsupported | ML-KEM-768: all 201 Wycheproof vectors passed | ML-KEM-1024: all 202 Wycheproof vectors passed
```

## Safety

PQLatte starts the command without a shell but with your privileges. Run a library you
do not trust in a container without network, as the lab does:

<!-- run: lab, exit 0 -->
```console
$ pqlatte scan "harness:docker run --rm -i --network none --read-only pqlatte-lab/wolfssl:5.9.2-avx2" -p mlkem-implicit-rejection --peer 1024
harness:docker run --rm -i --network none --read-only pqlatte-lab/wolfssl:5.9.2-avx2	mlkem-implicit-rejection	passed	ML-KEM-1024: 1568 mutated ciphertexts, all implicitly rejected
```
