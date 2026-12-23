#!/bin/sh
# Starts an s_server whose certificates are built from $PKI at container start.
# Entrypoint of the tls-x509-* targets and of tls-legacy.
set -eu
umask 077

# ca NAME ALGORITHM...: a self-signed CA
ca() {
  name=$1; shift
  openssl genpkey -algorithm "$@" -out "$name.key" 2>/dev/null
  openssl req -x509 -new -key "$name.key" -subj "/CN=pqlatte-lab $name" -days 30 -out "$name.pem"
}

# leaf NAME CA SIGN_OPTIONS ALGORITHM...: a server certificate signed by CA
leaf() {
  name=$1; issuer=$2; sign=$3; shift 3
  openssl genpkey -algorithm "$@" -out "$name.key" 2>/dev/null
  # shellcheck disable=SC2086 # SIGN_OPTIONS is a list
  openssl req -x509 -new -key "$name.key" -subj "/CN=pqlatte-lab $name" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "subjectAltName=IP:127.0.0.1" \
    -CA "$issuer.pem" -CAkey "$issuer.key" $sign -out "$name.pem"
}

p256="EC -pkeyopt ec_paramgen_curve:P-256"
case "$PKI" in
  # One ECC certificate under an RSA CA: RSA and ML-DSA clients are refused.
  classical)
    ca ca RSA -pkeyopt rsa_keygen_bits:3072
    # shellcheck disable=SC2086
    leaf server ca "-days 7" $p256
    set -- -cert server.pem -key server.key -cert_chain ca.pem
    ;;
  # An ECC and an ML-DSA certificate: the client's offer decides.
  dual)
    # shellcheck disable=SC2086
    ca ca $p256
    # shellcheck disable=SC2086
    leaf server ca "-days 7" $p256
    ca pqca ML-DSA-87
    leaf pqserver pqca "-days 7" ML-DSA-65
    set -- -cert server.pem -key server.key -cert_chain ca.pem \
      -dcert pqserver.pem -dkey pqserver.key -dcert_chain pqca.pem
    ;;
  # Everything wrong at once: RSA-1024, signed with SHA-1, expired.
  weak)
    ca ca RSA -pkeyopt rsa_keygen_bits:2048
    leaf server ca "-sha1 -not_before 20200101000000Z -not_after 20210101000000Z" \
      RSA -pkeyopt rsa_keygen_bits:1024
    set -- -cert server.pem -key server.key -cert_chain ca.pem -cipher "ALL:@SECLEVEL=0"
    ;;
  # A server nobody updated: SSL 3.0 to TLS 1.2, with RC4, 3DES, NULL and
  # anonymous suites next to one sound suite. ECDHE needs TLS 1.0, GCM TLS 1.2.
  legacy)
    ca ca RSA -pkeyopt rsa_keygen_bits:2048
    leaf server ca "-days 7" RSA -pkeyopt rsa_keygen_bits:2048
    suites=ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:DES-CBC3-SHA:RC4-SHA:AECDH-AES128-SHA:NULL-SHA
    set -- -cert server.pem -key server.key -cert_chain ca.pem -no_tls1_3 \
      -provider legacy -provider default -cipher "$suites:@SECLEVEL=0"
    ;;
  *)
    echo "unknown PKI: $PKI" >&2
    exit 1
    ;;
esac
echo "pqlatte-lab: $(openssl version) pki=$PKI"
exec openssl s_server -accept 4433 -www "$@"
