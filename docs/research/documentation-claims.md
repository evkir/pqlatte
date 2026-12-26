# Documentation against images

**Measured on 2026-12-26** with PQLatte after 0.5.0, on x86-64. What does the documentation of
popular servers say about post-quantum TLS and old TLS versions, and do their images from
Docker Hub do it? 30 images, each started with a certificate and no other TLS setting. MySQL
and MariaDB made the certificate themselves.

**Result.** Of 23 statements, 21 hold for all images they are about. One does not: a blog
article of HAProxy. One holds for `mariadb:latest`, but `mariadb:lts` and `mariadb:11.8` do not
meet its condition. The documentation of ten servers does not say what a client gets by
default; nine of them negotiate post-quantum key exchange anyway. No security bug was found.

## What the documentation says

| Documentation | Says | Images | Result |
|---|---|---|---|
| [NGINX blog](https://blog.nginx.org/blog/pqc-nginx) | “NGINX Open Source supports it by default when it uses OpenSSL 3.5 or later.” | `nginx:latest`, `nginx:1.30`, `nginx:1.29`, `nginx:1.28`, `nginx:alpine` | **confirmed**: 7 of 7 clients got a post-quantum key exchange |
| [nginx ssl_protocols](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols) | “Default: ssl_protocols TLSv1.2 TLSv1.3;” | `nginx:latest`, `nginx:1.30`, `nginx:1.29`, `nginx:1.28`, `nginx:alpine` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [HAProxy blog](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy) | “are only available when HAProxy is built by us” | `haproxy:latest`, `haproxy:3.2`, `haproxy:3.0`, `haproxy:lts-alpine` | **refuted**: the server accepts X25519MLKEM768 |
| [HAProxy 3.5 ssl-min-ver](https://docs.haproxy.org/3.5/configuration.html) | “The default value is "TLSv1.2".” | `haproxy:latest` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [Envoy 1.40 TLS](https://github.com/envoyproxy/envoy/blob/v1.40.2/docs/root/intro/arch_overview/security/ssl.rst) | “X25519MLKEM768 is included in the default ECDH curves for both downstream and upstream TLS connections (including FIPS builds).” | `envoyproxy/envoy:v1.40-latest` | **confirmed**: 7 of 7 clients got a post-quantum key exchange |
| [Envoy 1.40 TlsParameters](https://github.com/envoyproxy/envoy/blob/v1.40.2/api/envoy/extensions/transport_sockets/tls/v3/common.proto) | “Minimum TLS protocol version. By default, it's TLSv1_2 for both clients and servers.” | `envoyproxy/envoy:v1.40-latest` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [Traefik 3.8 TLS algorithms](https://github.com/traefik/traefik/blob/v3.8.3/docs/content/security/tls-algorithms.md) | “Without any TLS option, Traefik negotiates a post-quantum hybrid key exchange with every TLS 1.3 client that offers one.” | `traefik:3` | **confirmed**: 7 of 7 clients got a post-quantum key exchange |
| [Traefik 3.8 TLS algorithms](https://github.com/traefik/traefik/blob/v3.8.3/docs/content/security/tls-algorithms.md) | “Post-quantum hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), then X25519, CurveP256, CurveP384, CurveP521” | `traefik:3` | **confirmed**: the server accepts X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1, secp521r1 and no other group |
| [Traefik 3.8 TLS algorithms](https://github.com/traefik/traefik/blob/v3.8.3/docs/content/security/tls-algorithms.md) | “Minimum TLS version: TLS 1.2” | `traefik:3` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [Caddy tls directive](https://caddyserver.com/docs/caddyfile/directives/tls) | “specifies the list of EC groups to support. It is recommended to not change the defaults. Supported values are: x25519mlkem768 (PQC)” | `caddy:2` | **confirmed**: the server accepts X25519MLKEM768 |
| [Caddy tls directive](https://caddyserver.com/docs/caddyfile/directives/tls) | “Default min: tls1.2, Default max: tls1.3” | `caddy:2` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [MySQL 26.10 manual](https://dev.mysql.com/doc/refman/26.10/en/post-quantum-crytpography-ssl.html) | “PQC key exchange is preferred by default when available, but classical key exchange groups remain available as fallbacks unless PQC key exchange is explicitly required.” | `mysql:26.10` | **confirmed**: 7 of 7 clients got a post-quantum key exchange |
| [MySQL 9.7 manual](https://dev.mysql.com/doc/refman/9.7/en/encrypted-connection-protocols-ciphers.html) | “MySQL 9.7 does not support the old TLSv1 and TLSv1.1 protocols.” | `mysql:9.7` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [MariaDB documentation](https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/post-quantum-cryptography-in-mariadb-tls) | “MariaDB automatically negotiates ML-KEM for TLS 1.3 key exchange when linked against OpenSSL 3.5 or later, requiring no further configuration.” | `mariadb:latest` | **confirmed**: 7 of 7 clients got a post-quantum key exchange |
| [MariaDB documentation](https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/post-quantum-cryptography-in-mariadb-tls) | “MariaDB automatically negotiates ML-KEM for TLS 1.3 key exchange when linked against OpenSSL 3.5 or later, requiring no further configuration.” | `mariadb:lts`, `mariadb:11.8` | **refuted, or without OpenSSL 3.5**: 7 of 7 clients did not get a post-quantum key exchange |
| [PostgreSQL 18 ssl_groups](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS) | “The default is X25519:prime256v1.” | `postgres:18` | **confirmed**: the server accepts X25519, secp256r1 and no other group |
| [PostgreSQL 18 ssl_min_protocol_version](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-MIN-PROTOCOL-VERSION) | “The default is TLSv1.2” | `postgres:18` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [redis.conf 8.12](https://github.com/redis/redis/blob/8.12.2/redis.conf) | “By default, only TLSv1.2 and TLSv1.3 are enabled” | `redis:8`, `redis:8-alpine` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [redis.conf 7.4](https://github.com/redis/redis/blob/7.4.12/redis.conf) | “By default, only TLSv1.2 and TLSv1.3 are enabled” | `redis:7.4` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [valkey.conf 9.2](https://github.com/valkey-io/valkey/blob/9.2.2/valkey.conf) | “By default, only TLSv1.2 and TLSv1.3 are enabled” | `valkey/valkey:9` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [memcached 1.6 -h](https://github.com/memcached/memcached/blob/1.6.47/memcached.c) | “ssl_min_version: minimum protocol version to accept (default: tlsv1.2)” | `memcached:1.6` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [mosquitto.conf 2.1](https://mosquitto.org/man/mosquitto-conf-5.html) | “If left unset, the default is to allow TLS v1.3 and v1.2.” | `eclipse-mosquitto:2` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [Node.js 24 tls.DEFAULT_MIN_VERSION](https://github.com/nodejs/node/blob/v24.24.0/doc/api/tls.md) | “Default: 'TLSv1.2', unless changed using CLI options.” | `node:24-slim` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |
| [Python 3.13 ssl](https://docs.python.org/3.13/library/ssl.html) | “PROTOCOL_TLS, PROTOCOL_TLS_CLIENT, and PROTOCOL_TLS_SERVER use TLS 1.2 as minimum TLS version.” | `python:3.13-slim` | **confirmed**: accepted: TLS 1.2, TLS 1.3; everything older is refused |

- **Confirmed** and **refuted** come from [`pqlatte claims check`](../methodology/claims.md).
  A confirmed default means that seven offers of real clients got it, a confirmed minimum
  that no older version was accepted. Whether ML-KEM is computed correctly is another
  question, see [ML-KEM in server images](server-images.md).
- **HAProxy**: the article speaks of X25519MLKEM768 and SecP256r1MLKEM768 and means HAProxy
  Enterprise and the Community Performance Packages, which use AWS-LC. The four Docker
  Official Images use OpenSSL 3.5 and give X25519MLKEM768 to every client by default. With the
  article's own line, `ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256`,
  `haproxy:latest`, `3.2` and `3.0` negotiated both groups (tested by hand). HAProxy's
  [glossary](https://www.haproxy.com/glossary/what-is-post-quantum-cryptography-pqc) is
  right: it names AWS-LC or OpenSSL 3.5.
- **MariaDB**: the statement is not wrong. `mariadb:lts` (12.3.4) and `mariadb:11.8` are built on
  Ubuntu 24.04, which has OpenSSL 3.0.13. The page does not say which images or packages have
  OpenSSL 3.5; of these three, only `mariadb:latest` (13.1.2) has.
- **PostgreSQL** documents a classical default, and that is what the image has.
- **Caddy** lists the group as supported and does not say more about the default.

## What it leaves open

These pages do not say whether a client gets post-quantum key exchange by default.

| Documentation | Images | Post-quantum key exchange |
|---|---|---|
| [Apache httpd 2.4 mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html) | `httpd:2.4`, `httpd:2.4-alpine` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [Redis 8.12 TLS.md](https://github.com/redis/redis/blob/8.12.2/TLS.md) | `redis:8`, `redis:8-alpine` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [valkey.conf 9.2](https://github.com/valkey-io/valkey/blob/9.2.2/valkey.conf) | `valkey/valkey:9` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [memcached 1.6 doc/tls.txt](https://github.com/memcached/memcached/blob/1.6.47/doc/tls.txt) | `memcached:1.6` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [mosquitto.conf 2.1](https://mosquitto.org/man/mosquitto-conf-5.html) | `eclipse-mosquitto:2` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [RabbitMQ 4.4 TLS](https://www.rabbitmq.com/docs/ssl) | `rabbitmq:4` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [Node.js 24 tls](https://github.com/nodejs/node/blob/v24.24.0/doc/api/tls.md) | `node:24-slim` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [Python 3.13 ssl](https://docs.python.org/3.13/library/ssl.html) | `python:3.13-slim` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [MongoDB 9.0 hybrid PQC](https://www.mongodb.com/docs/manual/core/tls/enable-hybrid-pqc-tls/) | `mongo:9` | **by default**: 7 of 7 clients got a post-quantum key exchange |
| [MySQL 9.7 manual](https://dev.mysql.com/doc/refman/9.7/en/encrypted-connection-protocols-ciphers.html) | `mysql:9.7` | **not by default**: 7 of 7 clients did not get a post-quantum key exchange |

- **MongoDB** describes how to turn the group on, with a crypto policy on Amazon Linux 2023. The
  image needs no such step.
- **RabbitMQ** describes post-quantum groups only in the documentation of its next version, as
  something to configure.
- **Node.js** names X25519MLKEM768 as a value for `ecdhCurve`.
- **MySQL 9.7** has OpenSSL 3.5.10 loaded and still accepts only secp256r1, secp384r1 and
  secp521r1. MySQL 26.7 and 26.10 negotiate post-quantum groups.

## Limits

- One page or file was read for each statement, and for the second table the one that is linked.
  Another page of the same project can say more.
- The quotes are word for word, without markup and line breaks; the two minimum versions of
  nginx and Traefik are table cells joined to a line. Most were compared with the source files
  of the documentation, those of the NGINX and HAProxy blogs and of MySQL through a tool that
  reads web pages.
- The images are not always made by the authors of the documentation: Docker Official Images are
  built by others. A difference is not automatically an error of either side.
- Defaults only. Another distribution, package or setting can behave differently.

## Repeat it

On Linux with Docker, from a clone of the repository:

```bash
sudo env PQLATTE_OPENSSL="$PQLATTE_OPENSSL" "$(command -v python)" tools/documentation_claims.py
```

The quotes and checks are in [documentation-claims.toml](documentation-claims.toml). Tags move.
23 of the 30 images are those of [ML-KEM in server images](server-images.md#repeat-it), with the
same digests. The others:

```text
mysql@sha256:fc2e8fbc84d4faa389a761fa6033df1b4a40b21b4dc50b69eb5c2a8b0ac8adc3
mysql@sha256:5f4a2cb7e07ec00c119d129fea05b4f6013017ff1967eec9754c33dbb076be96
mariadb@sha256:396c449ce655b679f6abca2ecbcf7c2dfe1df233b3f22d83f2db17d5fcd1006c
mariadb@sha256:b34e1f2b9d369e43e98f3345357ad009bbbe05ccba97c83f1ee616b6f614d021
mariadb@sha256:2b25eed044d8a905fc485627cd479a424b44561ae5f5a39b63cc3e89edbb20d8
postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
mongo@sha256:798193aa1672bb8afd04afd2d1cca5db88e9f2f4a269215e984fbb9ecebcdee5
```
