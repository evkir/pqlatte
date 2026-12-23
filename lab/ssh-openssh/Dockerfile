# Ground-truth SSH target: OpenSSH sshd with a fixed KexAlgorithms list.
# Release tarballs from cdn.openbsd.org, pinned by sha256 (signatures by
# Damien Miller verified when the digests were recorded).
ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG OPENSSH_VERSION
ARG OPENSSH_SHA256
ARG OPENSSH_CRYPTO
ADD --checksum=sha256:${OPENSSH_SHA256} \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz \
    /src/openssh.tar.gz
WORKDIR /src
# OPENSSH_CRYPTO=builtin: only the crypto OpenSSH ships (curve25519, ed25519,
# sntrup761, ML-KEM in 10.x). 9.6p1 needs it: its configure refuses OpenSSL 3.5.
# OPENSSH_CRYPTO=openssl adds RSA, ECDSA and the old algorithms. libcrypto is
# linked statically (the linker script below), so the client still runs when
# copied out of the image.
# auth-passwd.c in 10.6p2 calls free() without <stdlib.h>; with OpenSSL the
# header arrives transitively, without it GCC 14 stops on the implicit
# declaration. Add the include only where it is missing.
RUN tar xzf openssh.tar.gz --strip-components=1 \
 && { grep -q '<stdlib.h>' auth-passwd.c \
      || sed -i 's|^#include <stdio.h>$|#include <stdio.h>\n#include <stdlib.h>|' auth-passwd.c; } \
 && case "$OPENSSH_CRYPTO" in \
      openssl) lib=$(dirname "$(find /usr/lib -name libcrypto.a)"); set --; \
               rm "$lib/libcrypto.so"; \
               echo 'GROUP ( -l:libcrypto.a -l:libz.a -l:libzstd.a )' > "$lib/libcrypto.so" ;; \
      builtin) set -- --without-openssl ;; \
      *) echo "OPENSSH_CRYPTO must be openssl or builtin" >&2; exit 1 ;; \
    esac \
 && ./configure --prefix=/opt/openssh --without-zlib "$@" \
      --with-privsep-path=/var/empty --with-privsep-user=nobody >/dev/null \
 && make -j"$(nproc)" >/dev/null \
 && make install-nokeys >/dev/null \
 && /opt/openssh/bin/ssh -V

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG OPENSSH_VERSION
LABEL org.opencontainers.image.title="pqlatte-lab-ssh-openssh" \
      dev.pqlatte.openssh.version="${OPENSSH_VERSION}"
COPY --from=build /opt/openssh /opt/openssh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY probe.sh /usr/local/bin/pqlab-ssh-probe
RUN useradd -r -u 10001 target \
 && mkdir -p /srv/ssh /var/empty && chown target /srv/ssh \
 && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/pqlab-ssh-probe
USER target
WORKDIR /srv/ssh
ENV PATH=/opt/openssh/bin:/opt/openssh/sbin:$PATH \
    SSH_KEX=default
EXPOSE 2222
HEALTHCHECK --interval=5s --timeout=5s --retries=5 \
  CMD pqlab-ssh-probe 127.0.0.1 2222 curve25519-sha256 | grep -q "^ok=1"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
