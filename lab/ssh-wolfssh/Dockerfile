# Ground-truth SSH client: wolfSSH's example client on a pinned wolfSSL, for
# ssh-client-rejection. wolfSSH 1.5.0 added the RFC 10042 hybrid key
# exchanges, and it decapsulates with whatever wolfSSL it was built against.
# WOLFSSL_CONFIGURE selects the ML-KEM code path, as in lab/kem-wolfssl
# (--enable-intelasm picks AVX2, where 5.7.0 to 5.9.1 skip 32 ciphertext
# bytes of an ML-KEM-1024 ciphertext).
ARG WOLFSSL_REF=v5.9.6-stable
ARG WOLFSSL_COMMIT=e45c9bb894c69176b7c1b8c45aa04fbe258a3370
ARG WOLFSSL_CONFIGURE=
ARG WOLFSSH_REF=v1.6.0-stable
ARG WOLFSSH_COMMIT=8221e4ee48c93da6cea3325a91de2ecc00ae5f56

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG WOLFSSL_REF
ARG WOLFSSL_COMMIT
ARG WOLFSSL_CONFIGURE
ARG WOLFSSH_REF
ARG WOLFSSH_COMMIT
# Git sources pinned by commit: the build fails if a tag moved.
ADD --checksum=${WOLFSSL_COMMIT} https://github.com/wolfSSL/wolfssl.git#${WOLFSSL_REF} /src/wolfssl
ADD --checksum=${WOLFSSH_COMMIT} https://github.com/wolfSSL/wolfssh.git#${WOLFSSH_REF} /src/wolfssh
WORKDIR /src/wolfssl
RUN ./autogen.sh >/dev/null 2>&1 \
 && ./configure --prefix=/opt/wolfssl --enable-static --disable-shared --enable-ssh \
      --enable-mlkem --enable-curve25519 --enable-ed25519 --enable-ecc \
      --disable-examples --disable-crypttests ${WOLFSSL_CONFIGURE} >/dev/null \
 && make -j"$(nproc)" >/dev/null \
 && make install >/dev/null
WORKDIR /src/wolfssh
RUN ./autogen.sh >/dev/null 2>&1 \
 && ./configure --with-wolfssl=/opt/wolfssl --enable-static --disable-shared >/dev/null \
 && make -j"$(nproc)" examples/client/client >/dev/null \
 && mkdir -p /opt/wolfssh && cp examples/client/client /opt/wolfssh/client \
 && cp -r keys /opt/wolfssh/keys \
 && /opt/wolfssh/client -? | head -2

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG WOLFSSL_REF
ARG WOLFSSL_CONFIGURE
ARG WOLFSSH_REF
LABEL org.opencontainers.image.title="pqlatte-lab-ssh-wolfssh" \
      dev.pqlatte.wolfssl.ref="${WOLFSSL_REF}" \
      dev.pqlatte.wolfssl.configure="${WOLFSSL_CONFIGURE}" \
      dev.pqlatte.wolfssh.ref="${WOLFSSH_REF}"
COPY --from=build /opt/wolfssh /opt/wolfssh
USER 10001
# The example client walks up from the working directory looking for keys/.
WORKDIR /opt/wolfssh
# -x stops right after the connection is up: the key exchange is all this
# client is here for. 1.6.0 has no known_hosts check, so no -Y is needed.
ENTRYPOINT ["./client", "-u", "pqlatte", "-P", "pqlatte", "-x"]
