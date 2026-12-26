# The same server as in Dockerfile, but built for musl and running on Alpine, as in the
# -alpine images of nginx, httpd, HAProxy or Redis. One image with two builds of
# libcrypto: /opt/openssl/lib as released, /opt/broken with the last 32 bytes of the
# ciphertext left out of the comparison. LD_LIBRARY_PATH=/opt/broken picks the latter.
FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
# Zig is a C compiler that brings musl and its headers along.
ADD --checksum=sha256:ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54 \
    https://files.pythonhosted.org/packages/59/e3/2a34676370a11c36b7cd04ffb2439c1089c0530cf4b01408c77cf7f8d9c3/ziglang-0.17.1-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl \
    /src/tools/ziglang.zip
ADD --checksum=sha256:1668a30fcc414debbb1604cd0a361b2f28a33a0ff6e74a74bc71766ee746e21f \
    https://files.pythonhosted.org/packages/b3/d8/b261671a4064a145ae8129c5585ac79d121d852055043d03b66ee0aa4653/patchelf-0.19.3.0-py3-none-manylinux1_x86_64.manylinux_2_5_x86_64.musllinux_1_1_x86_64.whl \
    /src/tools/patchelf.zip
ADD --checksum=sha256:${OPENSSL_SHA256} \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz \
    /src/openssl.tar.gz
WORKDIR /src
# Zig's musl goes by the name libc.so, Alpine's by libc.musl-x86_64.so.1, and it is Alpine
# that the lab stands for. Without -fPIC Zig's linker gives the program one address for
# stdin, stdout and stderr, and it prints nothing.
RUN cd tools && unzip -q ziglang.zip && unzip -q patchelf.zip \
 && install patchelf-*/scripts/patchelf /usr/local/bin/ \
 && chmod 0755 ziglang/zig && ln -s /src/tools/ziglang/zig /usr/local/bin/zig \
 && cd .. \
 && tar xzf openssl.tar.gz --strip-components=1 \
 && CC="zig cc -target x86_64-linux-musl -fno-sanitize=undefined -fPIC" AR="zig ar" RANLIB="zig ranlib" \
    ./Configure linux-x86_64 --prefix=/opt/openssl --libdir=lib no-module no-docs no-tests \
      no-async -Wl,-rpath,/opt/openssl/lib \
 && make -j"$(nproc)" >/dev/null \
 && make install_sw install_ssldirs >/dev/null \
 && sed -i "s/CRYPTO_memcmp(ctext, tmp_ctext, vinfo->ctext_bytes)/CRYPTO_memcmp(ctext, tmp_ctext, vinfo->ctext_bytes - 32)/" crypto/ml_kem/ml_kem.c \
 && test "$(grep -c -- "vinfo->ctext_bytes - 32)" crypto/ml_kem/ml_kem.c)" = 1 \
 && make -j"$(nproc)" >/dev/null \
 && mkdir /opt/broken \
 && cp libcrypto.so.3 /opt/broken/ \
 && for file in /opt/openssl/bin/openssl /opt/openssl/lib/lib*.so.3 /opt/broken/libcrypto.so.3; do \
      patchelf --replace-needed libc.so libc.musl-x86_64.so.1 "$file" || exit 1; done

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.title="pqlatte-lab-tls-openssl-musl"
COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /opt/broken /opt/broken
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
USER 1000:1000
WORKDIR /srv/tls
ENV PATH=/opt/openssl/bin:$PATH
HEALTHCHECK --interval=5s --timeout=3s --retries=5 \
  CMD openssl s_client -connect "${LISTEN}" -tls1_3 -brief </dev/null 2>&1 | grep -q "Protocol version: TLSv1.3"
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
