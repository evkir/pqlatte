# PQLatte with the OpenSSL and OpenSSH it needs. Build it with `make image`: the
# wheel in dist/ goes in as it is, so a release holds the same file as PyPI.
#
# The engines are built as in lab/tls-openssl and lab/ssh-openssh, whose verdicts
# the lab checks. tests/test_image.py keeps the versions and digests equal.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ARG TLSFUZZER_COMMIT=51aad6e9ae42f5b045fa9b76129fe0746631784d
ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS openssl
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ADD --checksum=sha256:${OPENSSL_SHA256} \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz \
    /src/openssl.tar.gz
WORKDIR /src
# SSL 3.0, RC4 and 3DES are off in a default build; tls-inventory has to offer them
# to learn whether a server still accepts them.
RUN tar xzf openssl.tar.gz --strip-components=1 \
 && ./Configure --prefix=/opt/openssl --libdir=lib no-shared no-module no-docs no-tests \
      enable-weak-ssl-ciphers enable-ssl3 enable-ssl3-method \
 && make -j"$(nproc)" >/dev/null \
 && make install_sw install_ssldirs >/dev/null \
 && /opt/openssl/bin/openssl version

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS openssh
ARG OPENSSH_VERSION
ARG OPENSSH_SHA256
ADD --checksum=sha256:${OPENSSH_SHA256} \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz \
    /src/openssh.tar.gz
WORKDIR /src
# libcrypto goes in statically, through a linker script in place of the shared one.
# auth-passwd.c in 10.6p2 lacks <stdlib.h>, see lab/ssh-openssh/Dockerfile.
RUN tar xzf openssh.tar.gz --strip-components=1 \
 && { grep -q '<stdlib.h>' auth-passwd.c \
      || sed -i 's|^#include <stdio.h>$|#include <stdio.h>\n#include <stdlib.h>|' auth-passwd.c; } \
 && lib=$(dirname "$(find /usr/lib -name libcrypto.a)") \
 && rm "$lib/libcrypto.so" \
 && echo 'GROUP ( -l:libcrypto.a -l:libz.a -l:libzstd.a )' > "$lib/libcrypto.so" \
 && ./configure --prefix=/opt/openssh --without-zlib \
      --with-privsep-path=/var/empty --with-privsep-user=nobody >/dev/null \
 && make -j"$(nproc)" ssh >/dev/null \
 && ./ssh -V

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS python
ARG PQLATTE_VERSION
COPY docker/requirements.txt dist/pqlatte-${PQLATTE_VERSION}-py3-none-any.whl /tmp/
RUN python -m venv --without-pip /opt/pqlatte \
 && pip --python /opt/pqlatte/bin/python install --no-cache-dir --no-deps \
      --only-binary=:all: --require-hashes -r /tmp/requirements.txt \
 && pip --python /opt/pqlatte/bin/python install --no-cache-dir --no-deps --no-index \
      /tmp/pqlatte-*.whl \
 && pip --python /opt/pqlatte/bin/python check

# tlsfuzzer is GPLv2: a program of its own, with its source, its licence and its own
# environment. PQLatte starts it and reads what it prints, as it does in the lab.
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS tlsfuzzer
ARG TLSFUZZER_COMMIT
COPY lab/tlsfuzzer/requirements.txt /tmp/
RUN python -m venv --without-pip /opt/tlsfuzzer-python \
 && pip --python /opt/tlsfuzzer-python/bin/python install --no-cache-dir --no-deps \
      --only-binary=:all: --require-hashes -r /tmp/requirements.txt
ADD https://github.com/tlsfuzzer/tlsfuzzer.git#${TLSFUZZER_COMMIT} /opt/tlsfuzzer

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ARG PQLATTE_VERSION
ARG REVISION=unknown
LABEL org.opencontainers.image.title="PQLatte" \
      org.opencontainers.image.description="Offensive post-quantum cryptography verification framework" \
      org.opencontainers.image.source="https://github.com/evkir/pqlatte" \
      org.opencontainers.image.licenses="Apache-2.0 AND GPL-2.0-only" \
      org.opencontainers.image.version="${PQLATTE_VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=openssl --chown=0:0 /opt/openssl/bin/openssl /src/LICENSE.txt /opt/engines/openssl/
COPY --from=openssh --chown=0:0 /src/ssh /src/LICENCE /opt/engines/openssh/
COPY --from=python /opt/pqlatte /opt/pqlatte
COPY --from=tlsfuzzer /opt/tlsfuzzer-python /opt/tlsfuzzer-python
COPY --from=tlsfuzzer /opt/tlsfuzzer /opt/tlsfuzzer
COPY lab/tlsfuzzer/wrapper.py /opt/tlsfuzzer-wrapper.py
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/pqlatte-entrypoint
# pdftotext, for `claims draft` with a PDF.
RUN apt-get update \
 && apt-get install -y --no-install-recommends poppler-utils \
 && rm -rf /var/lib/apt/lists/*
# The entrypoint adds the caller to /etc/passwd, so that file is writable. Without a
# set-uid program in the image, an entry there gives nobody more rights.
RUN pip uninstall -y --root-user-action=ignore pip \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && chmod 0666 /etc/passwd \
 && mkdir -m 0755 /work
ENV PATH=/opt/pqlatte/bin:$PATH \
    PQLATTE_OPENSSL=/opt/engines/openssl/openssl \
    PQLATTE_SSH=/opt/engines/openssh/ssh \
    PQLATTE_TLSFUZZER="env PYTHONPATH=/opt/tlsfuzzer PYTHONDONTWRITEBYTECODE=1 /opt/tlsfuzzer-python/bin/python /opt/tlsfuzzer-wrapper.py"
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["pqlatte-entrypoint"]
CMD ["--help"]
