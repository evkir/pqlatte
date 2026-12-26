# ML-KEM in server images

**Measured on 2026-12-24** with PQLatte after 0.2.0, on x86-64. 27 popular images from
Docker Hub, each started with an ECDSA certificate and no other TLS setting. Two questions
for each: which clients get ML-KEM, and is it computed correctly by the OpenSSL that the
server has loaded? The four Alpine images were measured again on 2026-12-26, from the same
digests, with PQLatte after 0.5.0: before, their library could not be tested.

**Result.** No wrong ML-KEM was found. In 25 of the 27 images every simulated real client
gets it by default. In `redis:7.4` and `mongo:8` nobody does. The library was tested in 18
images, which hold only 7 different libcrypto files: 11 images share one file. The other
9 were not tested, for the reasons in the table.

| Image | Clients that get ML-KEM | ML-KEM of the loaded OpenSSL |
|---|---|---|
| `nginx:latest` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `nginx:1.30` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `nginx:1.29` | all | **correct**: OpenSSL 3.5.5, `817bad46d133` |
| `nginx:1.28` | all | **correct**: OpenSSL 3.5.5, `cdc5fc45400d` |
| `nginx:alpine` | all | **correct**: OpenSSL 3.5.10, `aafc347fdec4` |
| `httpd:2.4` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `httpd:2.4-alpine` | all | **correct**: OpenSSL 3.5.10, `562391bace1d` |
| `haproxy:latest` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `haproxy:3.2` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `haproxy:3.0` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `haproxy:lts-alpine` | all | **correct**: OpenSSL 3.5.10, `562391bace1d` |
| `openresty/openresty:bookworm-fat` | all | **correct**: OpenSSL 3.5.10, `aa301e378141` |
| `php:8.4-apache` | all | not checked, apache2 has loaded another TLS library too |
| `python:3.13-slim` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `node:24-slim` | all | not checked, MainThread has not loaded libcrypto.so |
| `redis:8` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `redis:8-alpine` | all | **correct**: OpenSSL 3.5.10, `342e90b5d70f` |
| `redis:7.4` | none | not checked, no client negotiated ML-KEM |
| `valkey/valkey:9` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `valkey/valkey:8` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `memcached:1.6` | all | **correct**: OpenSSL 3.5.10, `95b6c56e628d` |
| `mongo:8` | none | not checked, mongod has loaded another TLS library too |
| `rabbitmq:4` | all but classical-first | not checked, beam.smp has not loaded libssl.so |
| `eclipse-mosquitto:2` | all | not checked, mosquitto has loaded another TLS library too |
| `caddy:2` | all | not checked, caddy has not loaded libcrypto.so |
| `traefik:3` | all | not checked, traefik has not loaded libcrypto.so |
| `envoyproxy/envoy:v1.40-latest` | all | not checked, envoy has not loaded libcrypto.so |

- **Clients**: the ten offers of [`tls-pq-negotiation`](../methodology/packs.md#tls-pq-negotiation),
  seven of them of real clients. `classical-first` is not one of those: it puts X25519
  first, and RabbitMQ follows the client's order.
- **Correct**: what [`tls-server-library`](../methodology/packs.md#tls-server-library) asks.
  ML-KEM-768 only, because no handshake here used another size: all chose X25519MLKEM768,
  but for one made-up offer at Traefik (SecP256r1MLKEM768). Behind the version is the start
  of the file's SHA-256.
- **Not checked** says nothing about the quality of the library. Go, Node.js and Envoy
  carry their TLS code inside the program. PHP, MongoDB and Mosquitto have loaded GnuTLS
  too, so PQLatte does not decide which library made the handshake.
- **Alpine**: the libcrypto tested is the unchanged file of the image, but it ran on the
  machine's glibc and not on Alpine's musl, as described
  [here](../methodology/packs.md#tls-server-library).

`postgres` is not in the table, because PQLatte 0.2.0 did not speak its way of starting TLS. It
is on the page [Documentation against images](documentation-claims.md), with MySQL and
MariaDB. For more products and versions, and since when they support ML-KEM, see
[pqstatus](https://pypi.org/project/pqstatus/). It does not say that it tests changed
ciphertexts or malformed keys, which is what this page adds. Whether an image negotiates
X25519MLKEM768 has been measured for far more images than here, by
[pqc-container-readiness](https://github.com/Srimukh99/pqc-container-readiness): 2,613 of
them at default settings. Its README does not mention tests of the library's ML-KEM.

The first run found a bug in PQLatte itself: HAProxy 3.5 locks itself into an empty
directory, and 0.2.0 reports it as "not checked".

## Repeat it

On Linux with Docker, from a clone of the repository:

```bash
sudo env PQLATTE_OPENSSL="$PQLATTE_OPENSSL" "$(command -v python)" tools/server_images.py
```

Tags move. These are the images of the table, in its order; pass one or more of them to
get the same rows:

```text
nginx@sha256:d7651a0bea498cc758e97b83fd83bfd43971169f4a5ef8009ccda1cec48813e7
nginx@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652
nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea
nginx@sha256:146adea4768b83c607d0bdfa4188464e3da6e0a3ad4475db1d1d8f64f27c29cc
nginx@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8
httpd@sha256:1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc
httpd@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34
haproxy@sha256:8d60bbe05933ed78b6608369fdb425d5344a486b2ecdda10bf407cf67b80c65a
haproxy@sha256:c7c13243c8cc6793365e823506234e8d03857faa12eef4bedc1ae0cfc0da81a8
haproxy@sha256:373cf9824183abde2c1410401257b4ed332dbdc1361e158081de3894c57c27c5
haproxy@sha256:eb760ad68bff4bef110822057c299adf13919dcf21bcd4883e16516e8c7f9388
openresty/openresty@sha256:606095c07f85094ca098c4a89115f95a9aba1d55fbe5cf9cdfcd06aaa0350baf
php@sha256:1811802e779f3f1926156ff8d1b299437cc161cd8272c2db0144bb79273fcff9
python@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
redis@sha256:1a83f8503a70bf0197c8a1dbf96a12ade5954714e9170955cc6e9159431b7a71
redis@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2
redis@sha256:19f8c410eb398a34e767a57c9fd37cb9fb6e8c7b34439db8e8b856d861c10669
valkey/valkey@sha256:4f4df4329a2987d49cc51196136f523cbba2f8bd331cca23a7d85ca058e2d28d
valkey/valkey@sha256:77155c89fcd7fd7a2c129f308630ca0807dc152b913897c7b03e5cfc29197dc0
memcached@sha256:7556bda7586467eb8af585e31bb15d105885ca3aab93e4f60c05178e3ca733ea
mongo@sha256:34be06c7f5c32c92e765027e9a06b6dd7765906e724a809e3e988155695bf236
rabbitmq@sha256:adbc4978c0a963c7318bae4ba862473c9ed50d0383c647d27ee22de5af5e13e8
eclipse-mosquitto@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4
caddy@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
traefik@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09
envoyproxy/envoy@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb
```
