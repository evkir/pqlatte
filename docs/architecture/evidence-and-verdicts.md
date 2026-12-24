# Evidence and verdicts

The rules on this page are enforced by the data model: a report that breaks one cannot
be created.

## Evidence

One thing that was seen, by which engine and when. Its `outcome` is one of:

| Outcome | Meaning |
|---|---|
| `observed` | a fact, not a test: "the server selected X25519" |
| `passed` | a check ran and the target did the right thing |
| `failed` | a check ran and the target did the wrong thing |

A check that could not run is `observed` with a summary that says "not checked". It is
never `passed`.

## Findings

A finding is one verdict on one target as one client saw it.

| Verdict | Claim | Needs |
|---|---|---|
| `absent` | the client offered post-quantum, the target cannot do it | any evidence |
| `supported` | the target can do it, this client did not get it | any evidence |
| `negotiated` | this client got it | the group or key exchange that was selected |
| `verified` | negotiated, and the implementation passed a check | the same, plus a passed check of the implementation and no failed one |
| `inconclusive` | nothing can be claimed | a reason |

The first four are ordered. `inconclusive` is not on that scale.

To tell `absent` from `supported`, the negotiation packs make one extra connection that
offers post-quantum groups only. If the server neither accepts it nor refuses it
clearly, a client that ended up with classical key exchange is `inconclusive`. So is
every client of a server that refuses all of them and shows no other sign of life.

**`verified` needs a link between the two.** The library packs test a library that you
start yourself. Nothing proves that a remote server runs that same build, so PQLatte does
not join them. [`tls-server-library`](../methodology/packs.md#tls-server-library) can show
the link, because it runs on the server: it finds the process at the other end of its own
connection and tests the file that this process has loaded.

The lab has a server with an OpenSSL that we broke. Every client gets ML-KEM from it, and
nothing on the wire tells it from a sound one:

<!-- run: lab, exit 4 -->
```console
$ pqlatte scan 127.0.0.1:14462 -p tls-server-library --peer chrome-158 -s lab/scope.toml
127.0.0.1:14462	tls-server-library	negotiated..negotiated	chrome-158=negotiated
127.0.0.1:14462	tls-server-library	failed	openssl (pid ...) runs /opt/openssl/lib/libcrypto.so.3, openssl-3.5.10 | ML-KEM-768: all 265 Wycheproof encapsulation vectors passed | ML-KEM-768: 2 of 201 Wycheproof vectors failed (tcId 200, 201); 2 of them implicit-rejection vectors | ML-KEM-768: original key returned for 32 (bytes 1056..1087); implicit rejection broken
127.0.0.1:14462	tls-server-library	VULNERABLE	medium: the server runs an OpenSSL with a wrong ML-KEM (ML-KEM-768)
```

## The range

A server treats clients differently, so a target gets a range:

- **floor**: the weakest conclusive verdict of all clients,
- **ceiling**: the strongest one,
- **complete**: false if any client was inconclusive. The text output then says
  `(incomplete)`.

This server prefers the key share a client already sent. Chrome gets ML-KEM; a client
that starts with X25519 does not, although both sides support it:

<!-- run: lab, exit 3 -->
```console
$ pqlatte scan 127.0.0.1:14433 -p tls-pq-negotiation --peer chrome-158 --peer classical-first --fail-under negotiated -s lab/scope.toml
127.0.0.1:14433	tls-pq-negotiation	supported..negotiated	chrome-158=negotiated,classical-first=supported
127.0.0.1:14433	classical	ECC	key exchange: X25519
```

`--fail-under` looks at the floor, and an incomplete range fails it.

## Vulnerabilities

A vulnerability needs at least one `failed` piece of evidence. Severity is set per
weakness and listed in [Packs](../methodology/packs.md). A CVE number is not assigned
automatically: the pack proves the behaviour, and the same behaviour can have more
than one cause.
Classical key exchange or a classical certificate is not a vulnerability here. It is
listed under `classical`, as something to migrate.
