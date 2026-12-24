# Ground-truth ML-KEM, ML-DSA and SLH-DSA target: liboqs at a pinned commit, called
# through PQLatte's own adapter (src/pqlatte/adapters/liboqs.py).
# The first argument picks the protocol: kem or sig.
ARG LIBOQS_REF=0.17.0
ARG LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83

FROM buildpack-deps:trixie@sha256:9ee2912b56201d736f585ef31f2ded84cd003b072c500d771d754d02c7f66dcc AS build
ARG LIBOQS_REF
ARG LIBOQS_COMMIT
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake ninja-build \
 && rm -rf /var/lib/apt/lists/*
# Git source pinned by commit: the build fails if the tag moved.
ADD --checksum=${LIBOQS_COMMIT} https://github.com/open-quantum-safe/liboqs.git#${LIBOQS_REF} /src/liboqs
RUN cmake -GNinja -S /src/liboqs -B /build -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
      "-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;SIG_slh_dsa_pure_sha2_128s;SIG_slh_dsa_pure_sha2_128f;SIG_slh_dsa_pure_sha2_192s;SIG_slh_dsa_pure_sha2_192f;SIG_slh_dsa_pure_sha2_256s;SIG_slh_dsa_pure_sha2_256f;SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f;SIG_slh_dsa_pure_shake_192s;SIG_slh_dsa_pure_shake_192f;SIG_slh_dsa_pure_shake_256s;SIG_slh_dsa_pure_shake_256f" \
 && ninja -C /build \
 && cp -L /build/lib/liboqs.so /opt/liboqs.so

FROM python:3.13-slim-trixie@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ARG LIBOQS_REF
LABEL org.opencontainers.image.title="pqlatte-lab-liboqs" \
      dev.pqlatte.liboqs.ref="${LIBOQS_REF}"
COPY --from=build /opt/liboqs.so /opt/liboqs.so
# The adapter and what it imports; tests/test_liboqs_image.py runs this very list.
COPY --from=adapters __init__.py _serve.py liboqs.py /opt/pqlatte/pqlatte/adapters/
ENV PQLATTE_LIBOQS=/opt/liboqs.so PYTHONPATH=/opt/pqlatte PYTHONDONTWRITEBYTECODE=1
USER 10001
ENTRYPOINT ["python", "-m", "pqlatte.adapters.liboqs"]
