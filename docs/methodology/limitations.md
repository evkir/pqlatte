# Limitations

What a result does not mean. The limits of single packs are in [Packs](packs.md).

**`negotiated` is about the key exchange.** The certificate can still be classical, and
so can other ports of the same host.

**`absent` is about one host and port on one day**, for the groups the engine can offer.
It does not show that an organisation has no post-quantum cryptography.

**A passed library check covers the build that ran.** The same version can be safe in C
and broken in AVX2: wolfSSL 5.9.1 is. Test the build you ship, on the processor you ship
it to.

**Library checks and network checks are connected in one place only.** That a server
negotiates ML-KEM and that you tested a library with the same version are two separate
facts. Only [`tls-server-library`](packs.md#tls-server-library) joins them, and only on
the server itself. No other built-in pack reports
[`verified`](../architecture/evidence-and-verdicts.md).

**`verified` is about ML-KEM and one file.** It says that the libcrypto the server has
loaded passed these tests, in another process on the same machine. If the server runs on
Alpine, that process uses the machine's glibc in place of musl. It does not cover the
server's own code, its certificate, its random numbers or side channels, and it trusts the
operating system: whoever controls the server can fool it.

**A confirmed claim is only as good as the check you chose.** What each check leaves out is
in [Vendor claims](claims.md#what-it-does-not-do).

**Vectors and bit flips find known kinds of mistakes.** A pass is not a proof of
correctness and not a FIPS 140 validation.

**No side channels.** Timing, power, faults and the quality of random numbers are not
tested.

**Discovery stays inside the scope.** `pqlatte discover` looks at the hosts and ports that the
scope file lists, see [Finding targets](scanning.md#finding-targets). A server that nobody
put into the scope is not found. PQLatte does not read source code or search files for
cryptography.

**No QUIC, IKE or WireGuard.** TLS on a TCP port and SSH only. STARTTLS works for
[seven protocols](scanning.md#servers-that-start-without-tls), not for LMTP, XMPP, NNTP,
Sieve or RDP. `tls-key-share-checks` cannot do STARTTLS at all.

**STARTTLS has been tested on software we ran ourselves**: PostgreSQL, MySQL, MariaDB,
Postfix, Dovecot, OpenLDAP and vsftpd, one or two versions of each. The lab repeats
PostgreSQL and Dovecot on every change.

**One address.** A name is tested at the address the engine connects to. Other servers
behind the same name may differ.

**The inventory packs have been compared with [61 servers](../research/inventory-servers.md)
that we started ourselves**, not yet with servers on the Internet or with appliances.

**Client offers age.** Browsers and languages change theirs. The versions covered are
in `src/pqlatte/clients.py`.

**The report names the OpenSSL or OpenSSH that made the connections by its version**, not
by its build. Distributions patch both. For `tls-key-share-checks` it says `tlsfuzzer-mlkem`
without a version: that is whatever `$PQLATTE_TLSFUZZER` starts.
