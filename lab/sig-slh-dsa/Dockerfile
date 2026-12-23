# Ground-truth SLH-DSA target: RustCrypto's slh-dsa crate behind a
# pqlatte-sig-harness/1 harness.
#   IMPL=rustcrypto-slh-dsa-0.2.0       the crate as published
#   IMPL=rustcrypto-slh-dsa-0.2.0-weak  DELIBERATELY BROKEN by the sed below:
#     the last step compares one byte of the root instead of all of them. We
#     know of no published slh-dsa release with a verification bug, so the lab
#     makes one to prove that the pack can fail.
# Crates are pinned by Cargo.lock checksums (--locked).
ARG IMPL=rustcrypto-slh-dsa-0.2.0

FROM rust:1.90-slim-trixie@sha256:7fa728f3678acf5980d5db70960cf8491aff9411976789086676bdf0c19db39e AS build
ARG IMPL
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY --from=rust-bench bench.rs /rust-bench/bench.rs
RUN cargo fetch --locked
RUN case "$IMPL" in *-weak) \
      f=$(ls "$CARGO_HOME"/registry/src/*/slh-dsa-0.2.0/src/hypertree.rs) \
      && grep -qx '        &root == pk_root' "$f" \
      && sed -i 's/^        &root == pk_root$/        root[0] == pk_root[0]/' "$f" ;; \
    esac
RUN PQLAB_IMPL="$IMPL" cargo build --release --locked --offline \
 && cp target/release/pqlatte-sig-harness /opt/pqlatte-sig-harness

FROM debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG IMPL
LABEL org.opencontainers.image.title="pqlatte-lab-sig-slh-dsa" \
      dev.pqlatte.impl="${IMPL}"
COPY --from=build /opt/pqlatte-sig-harness /usr/local/bin/pqlatte-sig-harness
USER 10001
ENTRYPOINT ["/usr/local/bin/pqlatte-sig-harness"]
