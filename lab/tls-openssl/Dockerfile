# Ground-truth TLS 1.3 target: OpenSSL s_server with a fixed group list.
# Build args pin the exact OpenSSL release and its tarball digest.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ADD --checksum=sha256:${OPENSSL_SHA256} \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz \
    /src/openssl.tar.gz
WORKDIR /src
# SSL 3.0, RC4 and 3DES are off in a default build. The client needs them to ask
# a server about them, and the tls-legacy target to accept them. no-module puts
# the legacy provider (RC4) into the binary, so it can be copied out alone.
RUN tar xzf openssl.tar.gz --strip-components=1 \
 && ./Configure --prefix=/opt/openssl --libdir=lib no-shared no-module no-docs no-tests \
      enable-weak-ssl-ciphers enable-ssl3 enable-ssl3-method \
 && make -j"$(nproc)" >/dev/null \
 && make install_sw install_ssldirs >/dev/null \
 && /opt/openssl/bin/openssl version

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG OPENSSL_VERSION
LABEL org.opencontainers.image.title="pqlatte-lab-tls-openssl" \
      dev.pqlatte.openssl.version="${OPENSSL_VERSION}"
COPY --from=build /opt/openssl /opt/openssl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY probe.sh /usr/local/bin/pqlab-probe
COPY pki.sh /usr/local/bin/pki.sh
RUN useradd -r -u 10001 target \
 && mkdir /srv/tls && chown target /srv/tls \
 && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/pqlab-probe /usr/local/bin/pki.sh
USER target
WORKDIR /srv/tls
ENV PATH=/opt/openssl/bin:$PATH \
    TLS_GROUPS=X25519MLKEM768:X25519
EXPOSE 4433
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD openssl s_client -connect 127.0.0.1:4433 -tls1_3 -brief </dev/null 2>&1 | grep -q "Protocol version: TLSv1.3"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
