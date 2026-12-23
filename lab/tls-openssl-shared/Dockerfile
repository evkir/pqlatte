# TLS 1.3 server that loads OpenSSL as a shared library, as nginx or Apache do.
# TAIL=32 builds a broken libcrypto: ML-KEM decapsulation leaves the last 32
# bytes of the ciphertext out of its comparison, the class of bug that wolfSSL
# 5.9.1 had. The server's handshakes are the same with and without it.
FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ARG TAIL=0
ADD --checksum=sha256:${OPENSSL_SHA256} \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz \
    /src/openssl.tar.gz
WORKDIR /src
RUN tar xzf openssl.tar.gz --strip-components=1 \
 && sed -i "s/CRYPTO_memcmp(ctext, tmp_ctext, vinfo->ctext_bytes)/CRYPTO_memcmp(ctext, tmp_ctext, vinfo->ctext_bytes - ${TAIL})/" crypto/ml_kem/ml_kem.c \
 && test "$(grep -c -- "vinfo->ctext_bytes - ${TAIL})" crypto/ml_kem/ml_kem.c)" = 1 \
 && ./Configure --prefix=/opt/openssl --libdir=lib no-module no-docs no-tests \
      -Wl,-rpath,/opt/openssl/lib \
 && make -j"$(nproc)" >/dev/null \
 && make install_sw install_ssldirs >/dev/null \
 && /opt/openssl/bin/openssl version

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
LABEL org.opencontainers.image.title="pqlatte-lab-tls-openssl-shared"
COPY --from=build /opt/openssl /opt/openssl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
USER 1000:1000
WORKDIR /srv/tls
ENV PATH=/opt/openssl/bin:$PATH
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD openssl s_client -connect "${LISTEN}" -tls1_3 -brief </dev/null 2>&1 | grep -q "Protocol version: TLSv1.3"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
