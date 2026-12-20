#!/bin/sh
# Starts a TLS 1.3-only s_server with the group list from $TLS_GROUPS.
# A fresh throwaway ECDSA P-256 cert is generated per container start.
set -eu
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout key.pem -out cert.pem -days 7 -subj "/CN=pqlatte-lab"
echo "pqlatte-lab: $(openssl version) groups=${TLS_GROUPS}"
exec openssl s_server -accept 4433 -tls1_3 -www \
  -cert cert.pem -key key.pem -groups "${TLS_GROUPS}"
