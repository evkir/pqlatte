# Container image

`ghcr.io/evkir/pqlatte` holds PQLatte and every program that its packs need: OpenSSL, OpenSSH,
tlsfuzzer and pdftotext. So it runs on systems whose own versions are too old, such as Ubuntu
24.04 with OpenSSL 3.0. All you need is Docker, on x86-64 or 64-bit Arm.

```bash
docker run --rm ghcr.io/evkir/pqlatte:0.7.0 packs list
```

## Scan a server

Put the [scope file](scanning.md#scope) into the current directory. The container sees that
directory as `/work`, and `--user` makes the files it writes yours:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/evkir/pqlatte:0.7.0 scan example.com -s scope.toml -f json -o scan.json
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/evkir/pqlatte:0.7.0 report scan.json -o report.html
```

- **Without `--user`** PQLatte runs as user 10001, who normally may not write to your
  directory. The scan then stops before the first connection, because every network scan
  writes an audit log.
- **A server on your own machine**: `127.0.0.1` is the container itself. On Linux add
  `--network host`.
- **Less rights**: `--cap-drop ALL --security-opt no-new-privileges` works with every
  command on this page but the one for [the library of a server](#test-the-library-of-a-running-server).
  That is how the tests run it.
- **Malformed key shares**: [`tls-key-share-checks`](packs.md#tls-key-share-checks) needs no
  setup here, only `-p tls-key-share-checks` and `allow = ["active"]` in the scope file.

## Test the library of a running server

[`tls-server-library`](packs.md#tls-server-library) looks into the server's process, so the
container runs on the server's machine and has to see that process:

```bash
docker run --rm --user 0 --pid host --network host \
  --cap-add SYS_PTRACE --cap-add CHECKPOINT_RESTORE --security-opt apparmor=unconfined \
  -v "$PWD:/work" ghcr.io/evkir/pqlatte:0.7.0 \
  scan 127.0.0.1:443 -p tls-server-library -s scope.toml
```

This gives the container the rights to read the memory of every process on the machine, about
what `sudo` gives an installed PQLatte. Use it for this pack only.

| Option | Why |
|---|---|
| `--user 0`, `--cap-add SYS_PTRACE` | to read another user's process |
| `--pid host`, `--network host` | to see the process and its connections |
| `--cap-add CHECKPOINT_RESTORE` | for a server in a chroot, such as HAProxy |
| `apparmor=unconfined` | Docker's AppArmor profile forbids the first, on Ubuntu for example |

The server's library itself is tested as the user `nobody`. It runs on the C library of the image,
glibc 2.41: a file that needs a newer one ends as "not checked". The audit log belongs to root.
Machines with SELinux have not been tried.

## Draft claims from a PDF

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/evkir/pqlatte:0.7.0 claims draft answers.pdf --target gateway.example.com:443 -o claims.toml
```

## Test a client

The [client packs](packs.md#tls-client-rejection) listen, so publish the port, and allow
`0.0.0.0` with `allow = ["active"]` in the scope file. That is the address inside the
container; `-p 127.0.0.1:4433:4433` decides who can reach it from outside.

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -p 127.0.0.1:4433:4433 \
  ghcr.io/evkir/pqlatte:0.7.0 scan client:0.0.0.0:4433 -p tls-client-rejection -s scope.toml
```

## Test a library

A harness has to be inside the container. The image has one for its own OpenSSL, the shared
one that Debian ships:

```bash
docker run --rm ghcr.io/evkir/pqlatte:0.7.0 \
  scan "harness:python -m pqlatte.adapters.openssl kem" -p mlkem-wycheproof
```

For a library of your own, build an image `FROM` this one, or
[install PQLatte](../../README.md#install) next to the library.

## In CI

A job fails as soon as one of the replayed clients does not get ML-KEM, see
[Exit codes](scanning.md#exit-codes):

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" ghcr.io/evkir/pqlatte:0.7.0 \
  scan staging.example.com -p tls-pq-negotiation --fail-under negotiated -s scope.toml
```

## What does not work in it

- **SSH packs with `--read-only` and `--user`**: ssh refuses to run for a user without a
  name, and the image cannot add one to a read-only `/etc/passwd`.
- **Musl libraries on Arm**: `tls-server-library` tests the libcrypto of an Alpine container on
  x86-64 only, in the image as outside it.

## What is in it

| Part | From |
|---|---|
| PQLatte | the same wheel as on PyPI |
| Python packages | PyPI, pinned by hash in `docker/requirements.txt` |
| OpenSSL 3.5.10, OpenSSH 10.6p2 | release tarballs pinned by SHA-256, built like those of the [lab](../../lab/README.md) |
| tlsfuzzer | git, pinned by the commit the lab uses; its Python packages pinned by hash |
| pdftotext | Debian's `poppler-utils`, the version of the day the image was built |
| Python 3.13 on Debian 13 | the official image, pinned by digest |

tlsfuzzer is under the GPLv2 and PQLatte under Apache-2.0. It is a separate program in
`/opt/tlsfuzzer`, with its source and licence; PQLatte starts it and reads what it prints. The
packages on PyPI do not contain it.

This OpenSSL can still speak SSL 3.0, RC4 and 3DES, because `tls-inventory` has to ask servers
about them. Use it for tests, not as the OpenSSL of anything else.

The verdicts of the image are compared with the [ground-truth lab](../../lab/README.md) on
every change to it, on both architectures. An image is not rebuilt between releases, so its Debian packages are as
old as the release.

A release attests the image. This checks that it was built by this repository's workflow, with
the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify oci://ghcr.io/evkir/pqlatte:0.7.0 --repo evkir/pqlatte
```

## Build it yourself

From a clone, with the development environment active:

```bash
make image        # pqlatte:local
make image-test   # against the running lab, see make up
```
