# Scanning

How to authorize, run and read a scan. The commands with output on this page run in the
test suite, some of them against the [lab](../../lab/README.md).

## Engines

| Needed for | Program | Taken from |
|---|---|---|
| `tls-pq-negotiation`, `tls-x509`, `tls-inventory`, `tls-server-library` | OpenSSL 3.5 or newer | `$PQLATTE_OPENSSL`, else `openssl` on `PATH` |
| `ssh-pq-kex`, `ssh-inventory` | OpenSSH 9.9 or newer | `$PQLATTE_SSH`, else `ssh` on `PATH` |
| `tls-key-share-checks` | tlsfuzzer | the command in `$PQLATTE_TLSFUZZER` |
| `tls-client-rejection` | nothing: it is the server, and the client under test connects to it | |
| `ssh-client-rejection` | nothing: it is the server, and the client under test connects to it | |
| library packs | a [harness](../architecture/writing-a-harness.md) | the target itself |

An older version is refused. The [container image](container.md) has both programs. From a
clone, `make engine` copies the lab's OpenSSL 3.5.10 and OpenSSH
10.6 clients to `.lab/bin/`; it needs the lab images (`make build`). Those builds can
also offer SSL 3.0, RC4 and 3DES, which most distributions leave out, and RSA and ECDSA
host keys:

```bash
make build engine
export PQLATTE_OPENSSL=$PWD/.lab/bin/openssl PQLATTE_SSH=$PWD/.lab/bin/ssh
```

## Scope

A network target is tested only if a scope file authorizes it. No flag turns this off.
[`examples/scope.toml`](../../examples/scope.toml) shows every field.

- **`host`** is a name, an address or a network. `*` is refused, and so is a network
  that covers the whole Internet. A name covers its subdomains only with
  `subdomains = true`.
- **`ports`** is mandatory: a list, or `"any"`.
- **`allow`** is `["discovery"]` unless you say otherwise. Discovery packs send only what
  a normal client sends. Active packs send malformed input. Both connect to the target;
  PQLatte has no purely passive pack. A third-party pack that does not say what it does
  counts as active, and so does any pack on a [`mysql://` target](#servers-that-start-without-tls).
- **`exclude`** wins over every target. An excluded name covers its subdomains and the
  addresses it resolves to; an excluded address covers the names that resolve to it. If a
  name that this needs does not resolve, the target is refused: exclude the address
  instead.
- **`expires`** is the last valid day.
- **`connections_per_minute`** holds for all targets together. The default is 60.
- **`audit_log`** gets one JSON line for the request, before and after each pack run and
  for each refusal. The report has the scope's name and SHA-256.

Ask before you scan. This connects to no target:

<!-- run: exit 2 -->
```console
$ pqlatte scope check 192.0.2.7:8443 192.0.2.5:8443 -p tls-x509 -s examples/scope.toml
192.0.2.7:8443	tls-x509	allowed
192.0.2.5:8443	tls-x509	refused	192.0.2.5 is excluded
```

One refused target stops the whole scan. If you did not pick packs with `-p`, a pack the
scope does not allow is `SKIPPED`, as long as another one is allowed on that target.

What the scope does not do:

- It does not know the addresses of an excluded name's subdomains. Exclude them by
  address if you scan a network. Two names on one address are told apart by name only, so
  one of them can be a target while the other is excluded.
- A name authorizes whatever address it resolves to. If the scope excludes an address,
  the name is looked up once, the scan connects only to the addresses that were checked,
  and the audit log names them.
- It stops mistakes, not an operator who edits the file. The audit log is not
  tamper-proof.
- `harness:` targets are local programs and need no scope.

## Finding targets

`pqlatte discover` lists what answers with TLS, STARTTLS or SSH among the hosts and ports
of the scope:

```bash
pqlatte discover -s scope.toml -f json -o found.json
pqlatte scan --found found.json -s scope.toml -f json -o scan.json
```

`scan --found` runs the TLS packs on the TLS servers and the SSH packs on the SSH servers.

**The scope decides about every name and address first.** A name that it does not cover is
listed as `not covered by the scope`; it is neither looked up in DNS nor connected to.
Subdomains are looked for only where the scope says `subdomains = true`.

Names come from here:

| Source | |
|---|---|
| `scope` | hosts in the scope file, and every address of a network |
| `list` | `--names FILE`, or `--names -` for stdin: `subfinder -d example.com -silent \| pqlatte discover -s scope.toml --names -` |
| `guess` | 20 likely names such as `mail`, `vpn` and `api`, if DNS knows them. Skipped if DNS knows every name. `--no-guess` turns it off |
| `certificate of ...` | names in the certificates of servers that were found |
| `certificate log` | [crt.sh](https://crt.sh/), only with `--ct`: it learns which domains you look at |

Collecting names connects to no target; the DNS servers see the questions. After that,
PQLatte connects to each port that the scope lists, one after the other and within its rate
limit. With `ports = "any"` these are the 22 usual ones for TLS, SSH and STARTTLS, not all 65535.

- It reads the greeting, and if there is none it tries a TLS handshake. It sends no other
  probes and does not tell which program a server is.
- A server that waits in plain text is recognised by its port only: 389 for LDAP, 5432 for
  PostgreSQL. On another port it is `unknown`.
- `plain` means that the server speaks a known protocol and offers no TLS.
- UDP, and so QUIC, is not looked at.
- It is slow on purpose. For a large network find open ports with a port scanner and put
  them into the scope.

Exit codes: 0 done, 2 bad arguments or refused, 5 nothing to scan was found, or something is
missing, for example because `--max-hosts` (256) was reached.

## Running

```bash
export PQLATTE_SCOPE=scope.toml
pqlatte scan example.com 10.0.0.5:8443 '[2001:db8::1]:443'
pqlatte scan example.com -p tls-pq-negotiation --peer chrome-158 --peer java-25.0.5
```

Without `-p`, every installed pack that accepts the target runs, except opt-in packs.
TLS and SSH packs both accept any network target, so pick packs when a scan mixes TLS
and SSH ports. The harness of a library you test runs with your privileges.

## Servers that start without TLS

Mail servers, databases and directories often begin in plain text and switch to TLS when
the client asks (STARTTLS). Name the protocol in the target:

<!-- run: lab, exit 0 -->
```console
$ pqlatte scan postgres://127.0.0.1:14472 -p tls-pq-negotiation --peer chrome-158 --peer classical-first -s lab/scope.toml
postgres://127.0.0.1:14472	tls-pq-negotiation	supported..negotiated	chrome-158=negotiated,classical-first=supported
postgres://127.0.0.1:14472	classical	ECC	key exchange: X25519
```

| Target | Port if you name none |
|---|---|
| `smtp://` | 25 |
| `imap://` | 143 |
| `pop3://` | 110 |
| `ftp://` | 21 |
| `ldap://` | 389 |
| `postgres://` | 5432 |
| `mysql://`, also MariaDB | 3306 |

This works with `tls-pq-negotiation`, `tls-inventory`, `tls-x509`, `tls-server-library`
and the TLS checks of [`claims`](claims.md). PQLatte asks for TLS, makes the handshake and
hangs up; it never logs in. Ports that speak TLS from the start, such as 465, 993 and 636,
need no protocol: `mail.example.com:993`.

- **A server that does not offer TLS is an error**, `StartTlsUnavailable`, and not
  `absent`: there was no key exchange to judge.
- **What a client does without TLS is not tested.** Anyone on the path can remove the offer
  of TLS, and a client that then goes on in plain text loses more than ML-KEM. See
  [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207#section-6).
- **`mysql://` needs `allow = ["active"]`.** MariaDB counts every handshake without a login
  as an error and shuts out an address after 100 of them (`max_connect_errors`), and with
  it every application that connects from there. It happened to us with MariaDB 12 in the
  third scan. Scan from a machine that no application uses; `FLUSH HOSTS` on the server lets
  the address in again. MySQL documents the same limit, but MySQL 9.7 did not block us.

## Reading the text output

Fields are separated by tabs. Three kinds of lines matter most:

<!-- run: lab, exit 4 -->
```console
$ pqlatte scan 127.0.0.1:14453 -p tls-x509 -s lab/scope.toml
127.0.0.1:14453	tls-x509	failed	rsa: RSA-1024, signed RSA/SHA-1, until 2021-01-01, chain of 2 classical; ... | ecc: refused (handshake_failure) | ml-dsa: refused (handshake_failure)
127.0.0.1:14453	tls-x509	VULNERABLE	medium: certificate key below 112 bits of security
127.0.0.1:14453	tls-x509	VULNERABLE	medium: certificate signed with a hash that is not collision resistant
127.0.0.1:14453	tls-x509	VULNERABLE	low: certificate outside its validity period
127.0.0.1:14453	classical	RSA	certificate key: RSA-1024; issuer key: RSA-2048
```

1. **One line per target and pack**: a verdict range such as `supported..negotiated`
   with the clients behind it, or `passed`, `failed` or `unchecked` for packs that make
   checks.
2. **`VULNERABLE`**: proven, with severity.
3. **`classical`**: RSA, elliptic curves, finite-field Diffie-Hellman and DSA that all
   packs together saw used, accepted or listed. It is what a migration has to replace on
   that port. Post-quantum hybrids are not in it.

`passed` means no check failed and at least one ran. Read the details: a parameter set
or client that was not checked is named there.

## Formats

| `-f` | Content |
|---|---|
| `text` | the lines above |
| `json` | everything, with all evidence; the only format that can be converted later |
| `html` | one page for people, without scripts or anything to load; no overall score |
| `sarif` | SARIF 2.1.0. A floor of `absent` is an error, `supported` a warning, `negotiated` a pass; what is unclear stays open |
| `cbom` | CycloneDX 1.7 with what the scan saw. Marked incomplete, because source code and files are not looked at |

A file written with `-o` is readable by you only, unless it was there before.

Save JSON once and convert it as often as you like:

```bash
pqlatte scan example.com -s scope.toml -f json -o scan.json
pqlatte report scan.json -o report.html
pqlatte report scan.json -f sarif -o pqlatte.sarif
```

To hand a report to somebody else, [sign](signing.md) it. To read one with a program, see
[Report format](report-format.md).

## Exit codes

| Exit | Meaning |
|---|---|
| 0 | the scan ran; no threshold was given or every target met it |
| 2 | bad arguments, a target is not authorized, or a pack failed on some target |
| 3 | a target's floor is below `--fail-under`, or some client was inconclusive |
| 4 | a pack proved a vulnerability |
| 5 | a target got no conclusive result: from any pack, or from a pack named with `-p` |

They are checked in the order 2, 4, 3, 5, and the first that applies is returned. An
SSH port scanned as TLS gives 5, not 0:

<!-- run: lab, exit 5 -->
```console
$ pqlatte scan 127.0.0.1:12221 -p tls-pq-negotiation --peer chrome-158 -s lab/scope.toml
127.0.0.1:12221	tls-pq-negotiation	inconclusive..inconclusive (incomplete)	chrome-158=inconclusive
```

In CI, `--fail-under negotiated` makes a job fail as soon as one of the replayed clients
falls back to classical key exchange.

## Repeating a scan

The report holds the command, the versions of PQLatte, of each pack
and of the OpenSSL or OpenSSH used, the scope's
hash and the time of every observation. The HTML report prints the command. Library
checks use fixed inputs, so the same build gives the same answers.
