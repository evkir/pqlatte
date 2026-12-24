#!/bin/sh
# s_server on the host's loopback, address and groups from the environment.
set -eu
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout key.pem -out cert.pem -days 7 -subj "/CN=pqlatte-lab"
echo "pqlatte-lab: $(openssl version) on ${LISTEN}"
exec openssl s_server -accept "${LISTEN}" -tls1_3 -www \
  -cert cert.pem -key key.pem -groups "${TLS_GROUPS}"
