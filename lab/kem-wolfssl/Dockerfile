# Ground-truth ML-KEM implementation target: wolfSSL at a pinned commit, with
# mlkem-tail (one-shot probe, kem suite) and a pqlatte-kem-harness/1 harness
# for the mlkem-implicit-rejection pack (kem-harness suite).
# WOLFSSL_CONFIGURE selects the code path (e.g. --enable-intelasm -> AVX2).
ARG WOLFSSL_REF=v5.9.2-stable
ARG WOLFSSL_COMMIT=ac01707f552c611fbd135cc723b2682b3e7f80f2
ARG WOLFSSL_CONFIGURE=--enable-intelasm

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG WOLFSSL_REF
ARG WOLFSSL_COMMIT
ARG WOLFSSL_CONFIGURE
# Git source pinned by commit: the build fails if the tag moved.
ADD --checksum=${WOLFSSL_COMMIT} https://github.com/wolfSSL/wolfssl.git#${WOLFSSL_REF} /src/wolfssl
WORKDIR /src/wolfssl
RUN ./autogen.sh >/dev/null 2>&1 \
 && ./configure --prefix=/opt/wolfssl --enable-static --disable-shared \
      --enable-mlkem --disable-examples --disable-crypttests ${WOLFSSL_CONFIGURE} >/dev/null \
 && make -j"$(nproc)" >/dev/null \
 && make install >/dev/null
COPY mlkem_tail.c /src/mlkem_tail.c
RUN cc -O2 -Wall -Wextra -Werror -I/opt/wolfssl/include /src/mlkem_tail.c \
      /opt/wolfssl/lib/libwolfssl.a -lm -lpthread -o /opt/mlkem-tail
COPY harness.c /src/harness.c
RUN cc -O2 -Wall -Wextra -Werror -I/opt/wolfssl/include /src/harness.c \
      /opt/wolfssl/lib/libwolfssl.a -lm -lpthread -o /opt/pqlatte-kem-harness

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG WOLFSSL_REF
ARG WOLFSSL_CONFIGURE
LABEL org.opencontainers.image.title="pqlatte-lab-kem-wolfssl" \
      dev.pqlatte.wolfssl.ref="${WOLFSSL_REF}" \
      dev.pqlatte.wolfssl.configure="${WOLFSSL_CONFIGURE}"
COPY --from=build /opt/mlkem-tail /usr/local/bin/mlkem-tail
COPY --from=build /opt/pqlatte-kem-harness /usr/local/bin/pqlatte-kem-harness
USER 10001
ENTRYPOINT ["/usr/local/bin/mlkem-tail"]
