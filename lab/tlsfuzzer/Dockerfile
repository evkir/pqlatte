# tlsfuzzer at a pinned commit: the engine of the tls-key-share-checks pack.
# GPLv2, so it stays a separate program in its own image; PQLatte only starts
# it and reads what it prints.
ARG TLSFUZZER_COMMIT=51aad6e9ae42f5b045fa9b76129fe0746631784d

FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ARG TLSFUZZER_COMMIT
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes -r /tmp/requirements.txt
# A git source is pinned by its commit hash.
ADD https://github.com/tlsfuzzer/tlsfuzzer.git#${TLSFUZZER_COMMIT} /opt/tlsfuzzer
# GPLv2 wrapper (see wrapper.py): adds IPv4/IPv6 and SNI, nothing else.
COPY wrapper.py /opt/wrapper.py
LABEL org.opencontainers.image.title="pqlatte-lab-tlsfuzzer" \
      org.opencontainers.image.licenses="GPL-2.0-only" \
      dev.pqlatte.tlsfuzzer.commit="${TLSFUZZER_COMMIT}"
ENV PYTHONPATH=/opt/tlsfuzzer PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
ENTRYPOINT ["python", "/opt/wrapper.py"]
