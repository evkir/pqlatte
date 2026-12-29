# The inventory packs against real servers

**Measured on 2026-12-28** with the packs of PQLatte 0.8.1, on x86-64: 36 TLS and 25 SSH
servers from Docker Hub images and Ubuntu packages of 2016 to 2026, some with their defaults,
some with everything switched on. The question: do `tls-inventory` and `ssh-inventory` list
exactly what a server accepts?

**Result.** The packs never listed anything that a server does not accept. For 57 of
the 61 servers the lists are the same. For the other 4, all TLS, suites are missing that
OpenSSL cannot offer: static ECDH in `rabbitmq:4` and OpenSSL 1.0.2, Camellia-GCM in GnuTLS 3.4 and
3.5. The pack now says in its evidence that it never offers those.

This is the state after five corrections. The comparison found these mistakes in 0.8.0:

- **`tls-pq-negotiation` was inconclusive for Java without ML-KEM** instead of `absent`: Java
  refuses with the alert `unexpected_message`, which the pack did not take for a refusal. For
  the same servers `tls-inventory` said that its list of groups may be cut short.
- The same happened with lighttpd on GnuTLS, which closes the connection without an alert,
  and for the groups of lighttpd on Mbed TLS 3.6. A silent close now counts as a refusal, if it
  happens twice and the server still works.
- `ssh-inventory` called Dropbear's `kexguess2@matt.ucc.asn.au` an unknown key exchange. It is
  a marker, not an algorithm.
- It did not know the SHA-2 names of SSH Communications Security, which AsyncSSH offers.
- It said that a `ssh-dss` host key was not received, and not that OpenSSH 10 can no longer ask
  for one.

## How

The packs leave every connection to OpenSSL and OpenSSH, and so they are blind where those
are. `tools/inventory_truth.py` shares no code with them. It writes its own ClientHello, a
valid one, with one cipher suite or one group per connection: 527 numbers from the IANA registry
for each version up to TLS 1.2, 9 suites and 23 groups for TLS 1.3. For SSH it reads the
lists that the server sends. Both were written by the same author, so a wrong idea about the
protocol could be in both.

## TLS

The numbers count what the prober found. No server accepted SSL 3.0. "Refuses with" is the
number of the alert (10 `unexpected_message`, 40 `handshake_failure`, 70 `protocol_version`,
71 `insufficient_security`).

| Server | TLS 1.0 | TLS 1.1 | TLS 1.2 | TLS 1.3 | Groups | Refuses with | Pack against prober |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nginx:latest` | - | - | 13 | 3 | 8 | 40; 70 | same |
| `nginx:alpine` | - | - | 13 | 3 | 8 | 40; 70 | same |
| `httpd:2.4` | - | - | 7 | 3 | 8 | 40; 70 | same |
| `httpd:2.4.39` | 2 | 2 | 7 | 3 | 5 | 40 | same |
| `haproxy:latest` | - | - | 7 | 3 | 8 | 40; 70 | same |
| `haproxy:lts-alpine` | - | - | 7 | 3 | 8 | 40; 70 | same |
| `caddy:2` | - | - | 3 | 3 | 3 | 70; 40 | same |
| `traefik:3` | - | - | 5 | 3 | 7 | 70; 40 | same |
| `envoyproxy/envoy:v1.40-latest` | - | - | 3 | 3 | 3 | 70; 40 | same |
| `redis:8` | - | - | 7 | 3 | 8 | 40; 70 | same |
| `node:24-slim` | - | - | 11 | 3 | 8 | 40; 70 | same |
| `python:3.13-slim` | - | - | 5 | 3 | 8 | 40; 70 | same |
| `mongo:8` | - | - | 15 | 3 | 10 | 40; 70 | same |
| `rabbitmq:4` | - | - | 9 | 4 | 9 | 70; 71 | tls1.2: 4 static ECDH suites missing |
| `eclipse-mosquitto:2` | - | - | 7 | 3 | 8 | 40; 70 | same |
| `postgres:18` | - | - | 13 | 3 | 2 | 40; 70 | same |
| nginx:latest, everything on | 15 | 15 | 50 | 3 | 8 | 40 | same |
| nginx:1.14, everything on | 9 | 9 | 37 | - | - | 40 | same |
| `mysql:8.4` | - | - | 8 | 4 | 3 | 40; 70 | same |
| `mariadb:lts` | - | - | 20 | 3 | 10 | 40; 70 | same |
| Tomcat 10.1, Java 25 | - | - | 14 | 3 | 13 | 70; 40; 10 | same |
| Tomcat 9, Java 17 | - | - | 14 | 3 | 10 | 70; 40; 10 | same |
| lighttpd, OpenSSL, Ubuntu 26.04 | - | - | - | 3 | 4 | 40; 70 | same |
| lighttpd, GnuTLS, Ubuntu 26.04 | - | - | - | 3 | 4 | closed | same |
| lighttpd, Mbed TLS, Ubuntu 26.04 | - | - | - | 4 | 4 | 70; 40; closed | same |
| lighttpd, Mbed TLS, Ubuntu 24.04 | - | - | 4 | - | - | 70; 40 | same |
| lighttpd, NSS, Ubuntu 24.04 | - | - | 4 | 1 | 9 | 70; 40 | same |
| gnutls-serv, Ubuntu 16.04 | 13 | 13 | 29 | - | - | 40 | tls1.2: 6 Camellia-GCM suites missing |
| gnutls-serv, Ubuntu 18.04 | 13 | 13 | 31 | - | - | 70; 40 | tls1.2: 6 Camellia-GCM suites missing |
| gnutls-serv, Ubuntu 20.04 | - | - | 18 | 4 | 10 | 70; 40 | same |
| gnutls-serv, Ubuntu 22.04 | - | - | 18 | 4 | 10 | 70; 40 | same |
| gnutls-serv, Ubuntu 24.04 | - | - | 18 | 4 | 10 | 70; 40 | same |
| gnutls-serv, Ubuntu 26.04 | - | - | 18 | 4 | 10 | 70; 40 | same |
| gnutls-serv, everything on, Ubuntu 20.04 | 6 | 6 | 18 | 4 | 10 | 70; 40 | same |
| s_server, everything on, Ubuntu 16.04 | 43 | 43 | 68 | - | - | 40 | static ECDH suites missing: 5 in TLS 1.0 and 1.1, 9 in TLS 1.2 |
| s_server, everything on, Ubuntu 18.04 | 26 | 26 | 80 | 3 | 5 | 40 | same |

## SSH

| Server | Says it is | Key exchanges | Host keys | Ciphers | MACs | Pack against prober |
| --- | --- | --- | --- | --- | --- | --- |
| OpenSSH, Ubuntu 16.04 | OpenSSH_7.2p2 Ubuntu-4ubuntu2.10 | 6 | 5 | 6 | 10 | same |
| OpenSSH, Ubuntu 18.04 | OpenSSH_7.6p1 Ubuntu-4ubuntu0.7 | 10 | 5 | 6 | 10 | same |
| OpenSSH, Ubuntu 20.04 | OpenSSH_8.2p1 Ubuntu-4ubuntu0.13 | 9 | 5 | 6 | 10 | same |
| OpenSSH, Ubuntu 22.04 | OpenSSH_8.9p1 Ubuntu-3ubuntu0.18 | 10 | 4 | 6 | 10 | same |
| OpenSSH, Ubuntu 24.04 | OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 | 10 | 4 | 6 | 10 | same |
| OpenSSH, Ubuntu 26.04 | OpenSSH_10.2p1 Ubuntu-2ubuntu3.8 | 8 | 4 | 6 | 10 | same |
| OpenSSH, everything on, Ubuntu 16.04 | OpenSSH_7.2p2 Ubuntu-4ubuntu2.10 | 8 | 6 | 16 | 19 | same |
| OpenSSH, everything on, Ubuntu 18.04 | OpenSSH_7.6p1 Ubuntu-4ubuntu0.7 | 12 | 6 | 11 | 16 | same |
| OpenSSH, everything on, Ubuntu 20.04 | OpenSSH_8.2p1 Ubuntu-4ubuntu0.13 | 13 | 6 | 11 | 16 | same |
| OpenSSH, everything on, Ubuntu 22.04 | OpenSSH_8.9p1 Ubuntu-3ubuntu0.18 | 13 | 6 | 10 | 16 | same |
| OpenSSH, everything on, Ubuntu 24.04 | OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 | 13 | 6 | 10 | 16 | same |
| OpenSSH, everything on, Ubuntu 26.04 | OpenSSH_10.2p1 Ubuntu-2ubuntu3.8 | 15 | 5 | 10 | 16 | same |
| Dropbear, Ubuntu 16.04 | dropbear_2016.72 | 6 | 3 | 9 | 5 | same |
| Dropbear, Ubuntu 18.04 | dropbear_2017.75 | 6 | 3 | 9 | 5 | same |
| Dropbear, Ubuntu 20.04 | dropbear_2019.78 | 7 | 3 | 6 | 3 | same |
| Dropbear, Ubuntu 22.04 | dropbear_2020.81 | 7 | 5 | 3 | 2 | same |
| Dropbear, Ubuntu 24.04 | dropbear_2022.83 | 7 | 5 | 3 | 2 | same |
| Dropbear, Ubuntu 26.04 | dropbear_2025.89 | 9 | 3 | 3 | 1 | same |
| linuxserver/openssh-server | OpenSSH_10.3 | 8 | 4 | 6 | 10 | same |
| Gitea 1.25, Go | Go | 8 | 3 | 6 | 6 | same |
| ProFTPD mod_sftp, Ubuntu 24.04 | mod_sftp | 13 | 5 | 10 | 12 | same |
| Erlang, Ubuntu 26.04 | Erlang/5.2.11.4 | 10 | 4 | 10 | 6 | same |
| AsyncSSH, Ubuntu 26.04 | AsyncSSH_2.21.1 | 16 | 9 | 6 | 15 | same |
| Paramiko, Ubuntu 26.04 | paramiko_4.0.0 | 10 | 4 | 9 | 8 | same |
| Twisted, Ubuntu 26.04 | Twisted_25.5.0 | 6 | 4 | 7 | 5 | same |

## What this does not show

- **No server on the Internet was asked**, and no appliance, load balancer or CDN. Those may
  refuse in ways that no server here does.
- One certificate type per server decides which suites it can accept. nginx "everything on" and
  `s_server` have RSA and ECDSA, the images of the first rows ECDSA only, the others RSA.
- lighttpd with wolfSSL, and with NSS on Ubuntu 26.04, did not start with our settings.
  Windows (Schannel) and Apple's TLS were not tried.
- The size of RSA host keys, which `ssh-inventory` reads too, was not compared.
- `GSSAPIKeyExchange yes` on Ubuntu 26.04 makes sshd count each of the pack's connections as a
  failed login. It blocked us after four, and the pack ended with an error, as it should.

[pqscan](https://pypi.org/project/pqscan/) says in its README that it is checked against public
endpoints with known answers before each release. We have no such test.

## Repeat it

On Linux with Docker, from a clone of the repository. It downloads several gigabytes, and with
the images in place it took us two minutes:

```bash
python tools/inventory_servers.py
```

Tags and packages move. These were the images:

```text
nginx:latest                       sha256:d7651a0bea498cc758e97b83fd83bfd43971169f4a5ef8009ccda1cec48813e7
nginx:alpine                       sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
httpd:2.4                          sha256:1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc
httpd:2.4.39                       sha256:dc4c86bc90593c6e4c5b06872a7a363fc7d4eec99c5d6bfac881f7371adcb2c4
haproxy:latest                     sha256:8d60bbe05933ed78b6608369fdb425d5344a486b2ecdda10bf407cf67b80c65a
haproxy:lts-alpine                 sha256:eb760ad68bff4bef110822057c299adf13919dcf21bcd4883e16516e8c7f9388
caddy:2                            sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
traefik:3                          sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09
envoyproxy/envoy:v1.40-latest      sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb
redis:8                            sha256:1a83f8503a70bf0197c8a1dbf96a12ade5954714e9170955cc6e9159431b7a71
node:24-slim                       sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
python:3.13-slim                   sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
mongo:8                            sha256:34be06c7f5c32c92e765027e9a06b6dd7765906e724a809e3e988155695bf236
rabbitmq:4                         sha256:af3a0072cf55bac9745554d5655efd2fe88ee796757977040f09b85f5f2bbf62
eclipse-mosquitto:2                sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4
postgres:18                        sha256:6ffe8a1f493d046f17c6ba72238347d9b9c63bf90d1dd385ecee394942eaf8bc
nginx:1.14                         sha256:f7988fb6c02e0ce69257d9bd9cf37ae20a60f1df7563c3a2a6abe24160306b8d
mysql:8.4                          sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea
mariadb:lts                        sha256:b34e1f2b9d369e43e98f3345357ad009bbbe05ccba97c83f1ee616b6f614d021
tomcat:10.1-jre25-temurin-noble    sha256:6aa184bccd6a59b5ca368867b3661cd3291ef1054b023a8e568c963509561c34
tomcat:9-jre17                     sha256:f2519be348d84b1e0a685a8b1bb8ae689bfe927292cdb792ca45abb306a35ce9
linuxserver/openssh-server:latest  sha256:8dd932153acfe9701ede47c0ace689f1230494f891a12171be7ac88de77b5e4d
gitea/gitea:1.25                   sha256:f846d26a4fc389c5806a580a765e00bfdd1fd181e6f2060da98ea2669d914472
```
