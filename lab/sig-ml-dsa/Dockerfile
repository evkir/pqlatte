# Ground-truth ML-DSA target: RustCrypto's ml-dsa crate behind a
# pqlatte-sig-harness/1 harness. RELEASE picks the crate version:
#   0.1.0-rc.3  accepts repeated hint indices (CVE-2026-24850) and refuses
#               valid signatures that reach use_hint(1, 0) (GHSA-h37v-hp6w-2pp8)
#   0.1.3       both fixed
# Crates are pinned by Cargo.lock checksums (--locked).
ARG RELEASE=0.1.3

FROM rust:1.90-slim-trixie@sha256:7fa728f3678acf5980d5db70960cf8491aff9411976789086676bdf0c19db39e AS build
ARG RELEASE
WORKDIR /src/release
COPY ${RELEASE}/Cargo.toml ${RELEASE}/Cargo.lock ./
COPY src ../src
COPY --from=rust-bench bench.rs /rust-bench/bench.rs
RUN cargo build --release --locked \
 && cp target/release/pqlatte-sig-harness /opt/pqlatte-sig-harness

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG RELEASE
LABEL org.opencontainers.image.title="pqlatte-lab-sig-ml-dsa" \
      dev.pqlatte.ml_dsa.version="${RELEASE}"
COPY --from=build /opt/pqlatte-sig-harness /usr/local/bin/pqlatte-sig-harness
USER 10001
ENTRYPOINT ["/usr/local/bin/pqlatte-sig-harness"]
