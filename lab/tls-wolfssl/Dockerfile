# Ground-truth TLS 1.3 target: wolfSSL's example server at a pinned commit,
# for the key-share checks. Middlebox compatibility is on because tlsfuzzer
# expects it; releases before 5.9.4 only have the macro, not a configure flag.
# The image also carries the example client, which tls-client-rejection tests.
# WOLFSSL_CONFIGURE selects the ML-KEM code path, as in lab/kem-wolfssl
# (--enable-intelasm picks AVX2, where 5.7.0 to 5.9.1 skip 32 ciphertext bytes).
ARG WOLFSSL_REF=v5.9.6-stable
ARG WOLFSSL_COMMIT=e45c9bb894c69176b7c1b8c45aa04fbe258a3370
ARG WOLFSSL_CONFIGURE=

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG WOLFSSL_REF
ARG WOLFSSL_COMMIT
ARG WOLFSSL_CONFIGURE
# Git source pinned by commit: the build fails if the tag moved.
ADD --checksum=${WOLFSSL_COMMIT} https://github.com/wolfSSL/wolfssl.git#${WOLFSSL_REF} /src/wolfssl
WORKDIR /src/wolfssl
RUN ./autogen.sh >/dev/null 2>&1 \
 && ./configure --enable-static --disable-shared --enable-tls13 --enable-mlkem \
      --enable-supportedcurves --enable-curve25519 --enable-ecc --disable-crypttests \
      ${WOLFSSL_CONFIGURE} CPPFLAGS=-DWOLFSSL_TLS13_MIDDLEBOX_COMPAT >/dev/null \
 && make -j"$(nproc)" examples/server/server examples/client/client >/dev/null \
 && mkdir -p /opt/wolfssl-tls \
 && cp examples/server/server examples/client/client /opt/wolfssl-tls/ \
 && cp -r certs /opt/wolfssl-tls/certs

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG WOLFSSL_REF
ARG WOLFSSL_CONFIGURE
LABEL org.opencontainers.image.title="pqlatte-lab-tls-wolfssl" \
      dev.pqlatte.wolfssl.ref="${WOLFSSL_REF}" \
      dev.pqlatte.wolfssl.configure="${WOLFSSL_CONFIGURE}"
COPY --from=build /opt/wolfssl-tls /opt/wolfssl-tls
USER 10001
# The example programs open certs/ relative to the working directory.
WORKDIR /opt/wolfssl-tls
EXPOSE 4433
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD ["./client", "-h", "127.0.0.1", "-p", "4433", "-v", "4", "-d"]
# TLS 1.3, any interface, no client certificate, serve forever, HTTP reply,
# go on after a failed handshake.
ENTRYPOINT ["./server", "-p", "4433", "-v", "4", "-b", "-d", "-i", "-g", "-x"]
