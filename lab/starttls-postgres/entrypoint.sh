#!/bin/sh
# Starts the image's own PostgreSQL with a fresh certificate and the settings in "$@".
# Entrypoint of the starttls-postgres-* targets.
set -eu
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/key.pem -out /tmp/cert.pem -days 7 -subj "/CN=pqlatte-lab" 2>/dev/null
# The lab holds no data and nobody logs in.
export POSTGRES_HOST_AUTH_METHOD=reject POSTGRES_PASSWORD=unused
exec docker-entrypoint.sh postgres \
  -c ssl_cert_file=/tmp/cert.pem -c ssl_key_file=/tmp/key.pem "$@"
