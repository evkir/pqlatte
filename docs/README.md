# Documentation

New here? Read [Scanning](methodology/scanning.md), then
[Evidence and verdicts](architecture/evidence-and-verdicts.md).

**Methodology**

- [Scanning](methodology/scanning.md): authorize, run and read a scan; formats; exit codes
- [Container image](methodology/container.md): scan without installing OpenSSL or OpenSSH
- [Vendor claims](methodology/claims.md): test what a vendor says, claim by claim
- [Report format](methodology/report-format.md): JSON schemas, what may change, evidence data
- [Signed reports](methodology/signing.md): who stands behind a report, and do its verdicts follow
- [Packs](methodology/packs.md): what each test asks, how, and what it leaves out
- [Benchmarks](methodology/benchmarks.md): measuring libraries
- [Limitations](methodology/limitations.md): what a result does not mean

**Architecture**

- [Overview](architecture/overview.md): how a scan works, the parts, the decisions
- [Evidence and verdicts](architecture/evidence-and-verdicts.md): what may be claimed, and when
- [Writing a pack](architecture/writing-a-pack.md): add a test
- [The pack API](architecture/pack-api.md): what a pack may rely on, and what may change
- [Writing a harness](architecture/writing-a-harness.md): connect a library

**Research**

- [Reproduced bugs](research/reproduced-bugs.md): published bugs that PQLatte finds
- [Do real clients reject a changed ciphertext?](research/client-families.md): Chromium,
  Firefox, GnuTLS, Go, Java, OpenSSH, PuTTY, libssh and others, asked over the wire
- [ML-KEM in server images](research/server-images.md): nginx, HAProxy, Redis and others, tested
- [The inventory packs against real servers](research/inventory-servers.md): 61 servers, compared
  with a prober that uses neither OpenSSL nor ssh
- [Documentation against images](research/documentation-claims.md): what servers promise about
  post-quantum TLS, and what their images do
- [Score in the securagen lab](research/securagen-lab.md): PQLatte in a test by others, and
  the bugs that found
- [Comparison with other tools](research/comparison.md): where PQLatte is ahead and behind

**Elsewhere**: [examples](../examples/README.md), [ground-truth lab](../lab/README.md),
[releasing](../RELEASING.md), [security policy](../SECURITY.md).

Blocks with a command and its output are executed by `tests/test_docs.py`, and other
`pqlatte` commands are checked against the real command line. If you change the output of
a command, the tests tell you which page to update.
