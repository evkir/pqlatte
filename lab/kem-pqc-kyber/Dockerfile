# Ground-truth Kyber round 3 target: the pqc_kyber crate (0.7.1, last release,
# unmaintained) behind a pqlatte-kem-harness/1 harness. FEATURES=avx2 selects
# the AVX2 backend whose no-op cmov skips implicit rejection
# (RUSTSEC-2026-0290); empty FEATURES is the reference backend.
# Crates are pinned by Cargo.lock checksums (--locked).
ARG FEATURES=""

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG FEATURES
RUN apt-get update \
 && apt-get install -y --no-install-recommends cargo \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked ${FEATURES:+--features "$FEATURES"} \
 && cp target/release/pqlatte-harness-pqc-kyber /opt/pqlatte-kem-harness

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG FEATURES
LABEL org.opencontainers.image.title="pqlatte-lab-kem-pqc-kyber" \
      dev.pqlatte.pqc_kyber.version="0.7.1" \
      dev.pqlatte.pqc_kyber.features="${FEATURES}"
COPY --from=build /opt/pqlatte-kem-harness /usr/local/bin/pqlatte-kem-harness
USER 10001
ENTRYPOINT ["/usr/local/bin/pqlatte-kem-harness"]
