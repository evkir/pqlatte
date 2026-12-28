# Examples

| Path | What it is | Guide |
|---|---|---|
| [`scope.toml`](scope.toml) | a scope file with every field in use | [Scope](../docs/methodology/scanning.md#scope) |
| [`claims.toml`](claims.toml) | what a vendor told you, one claim per check | [Vendor claims](../docs/methodology/claims.md) |
| [`harness/pyca_harness.py`](harness/pyca_harness.py) | connects a library, Python's `cryptography`, to the KEM and signature packs | [Writing a harness](../docs/architecture/writing-a-harness.md) |
| [`reports/`](reports/) | JSON reports, genuine and forged, with what a reader has to notice | [below](#reports) |
| [`securagen-lab/`](securagen-lab/) | a pack of two client offers, and a script that turns a report into answers for another project's test | [Score in the securagen lab](../docs/research/securagen-lab.md) |
| [`custom-pack/`](custom-pack/) | an installable pack that tests a server with your own clients' TLS offers | [Writing a pack](../docs/architecture/writing-a-pack.md) |

They run in the test suite (`tests/test_examples.py`), so they work with the code
next to them. Run the commands below from the repository root.

## Scope

This connects to nothing. The second target is excluded, so the scan would be refused:

<!-- run: exit 2 -->
```console
$ pqlatte scope check 192.0.2.7:8443 192.0.2.5:8443 -p tls-x509 -s examples/scope.toml
192.0.2.7:8443	tls-x509	allowed
192.0.2.5:8443	tls-x509	refused	192.0.2.5 is excluded
```

## Harness

<!-- run: exit 0 -->
```console
$ pqlatte scan "harness:python examples/harness/pyca_harness.py kem" -p mlkem-wycheproof --peer 768
harness:python examples/harness/pyca_harness.py kem	mlkem-wycheproof	passed	ML-KEM-768: all 201 Wycheproof vectors passed
```

## Reports

For programs that read PQLatte's JSON. Four files are genuine scans of the
[lab](../lab/README.md). The others are forged from them by
`tools/example_reports.py`, one change each, and
[`expected.json`](reports/expected.json) says in `noticed_by` who has to notice it:

| `noticed_by` | |
|---|---|
| `null` | genuine: nothing to notice |
| `schema` | does not fit the published schema, such as `verified` without a passed test |
| `verdicts` | fits the schema, but a verdict does not follow from the evidence. `pqlatte verify` says so once the file is signed |
| `nobody` | the evidence itself is made up, and fits. Only another scan can tell |

<!-- run: exit 0 -->
```console
$ pqlatte report examples/reports/supported.json -f text
127.0.0.1:14435	tls-pq-negotiation	supported..negotiated	chrome-158=negotiated,classical-first=supported,openssl-3.5=negotiated
127.0.0.1:14435	classical	ECC	key exchange: X25519
```

## Custom pack

`pqlatte` finds a pack once its package is installed next to it:

```bash
uv pip install -e examples/custom-pack
pqlatte packs show example-own-clients
```

With the [lab](../lab/README.md) running, against a server that has the terminal's
hybrid and still takes its classical key share:

<!-- not run: needs the pack installed; tests/test_examples.py checks the verdicts -->
```console
$ pqlatte scan 127.0.0.1:14437 -p example-own-clients -s lab/scope.toml
127.0.0.1:14437	example-own-clients	supported..supported	agent=supported,terminal=supported
127.0.0.1:14437	classical	ECC	key exchange: X25519, secp256r1
```

Remove it with `uv pip uninstall pqlatte-example-pack`.
