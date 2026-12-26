#!/usr/bin/env python3
"""What clients get from server images, and whether the OpenSSL inside computes ML-KEM right.

    sudo env PQLATTE_OPENSSL="$PQLATTE_OPENSSL" "$(command -v python)" \
        tools/server_images.py [IMAGE ...]

Starts each image with a certificate and no other TLS setting, runs the pack
tls-server-library against the container's own address and prints the table of
docs/research/server-images.md and the digests of the images. Without arguments:
the images of that page, by tag. To repeat a row exactly, pass its digest
(nginx@sha256:...).

Needs Docker, Linux and root (other users' processes). Nothing is published on
the host, and the containers are removed again.
"""

import datetime
import json
import re
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

START_S = 60.0

FILES = {
    "nginx.conf": "server{listen 443 ssl;ssl_certificate /t/c.pem;ssl_certificate_key /t/k.pem;}",
    "apache.conf": """ServerName t
<VirtualHost *:443>
SSLEngine on
SSLCertificateFile /t/c.pem
SSLCertificateKeyFile /t/k.pem
</VirtualHost>
""",
    "httpd.conf": """LoadModule ssl_module modules/mod_ssl.so
Listen 443
Include /t/apache.conf
""",
    "php.sh": "#!/bin/sh\na2enmod ssl\nexec apache2-foreground\n",
    # PostgreSQL refuses a key that others can read.
    "postgres.sh": """#!/bin/sh
install -o postgres -m 600 /t/k.pem /tmp/k.pem
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/t/c.pem -c ssl_key_file=/tmp/k.pem
""",
    "haproxy.cfg": """defaults
 mode http
 timeout client 9s
 timeout server 9s
 timeout connect 9s
frontend f
 bind :443 ssl crt /t/both.pem
 http-request return status 200
""",
    "mosquitto.conf": """listener 443
certfile /t/c.pem
keyfile /t/k.pem
allow_anonymous true
""",
    "Caddyfile": """{
 admin off
 auto_https off
}
:443 {
 tls /t/c.pem /t/k.pem
 respond ok
}
""",
    "traefik.yml": """tls:
  stores:
    default:
      defaultCertificate: {certFile: /t/c.pem, keyFile: /t/k.pem}
http:
  routers:
    r: {rule: "PathPrefix(`/`)", service: s, tls: {}, entryPoints: [w]}
  services:
    s: {loadBalancer: {servers: [{url: "http://127.0.0.1:1"}]}}
""",
    "envoy.yaml": """static_resources:
  listeners:
  - address: {socket_address: {address: 0.0.0.0, port_value: 443}}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/{tls}.DownstreamTlsContext
          common_tls_context:
            tls_certificates:
            - {certificate_chain: {filename: /t/c.pem}, private_key: {filename: /t/k.pem}}
      filters:
      - name: envoy.filters.network.echo
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.echo.v3.Echo
""".replace("{tls}", "envoy.extensions.transport_sockets.tls.v3"),
    "server.py": """import http.server, ssl
s = http.server.ThreadingHTTPServer(("", 443), http.server.SimpleHTTPRequestHandler)
c = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
c.load_cert_chain("/t/c.pem", "/t/k.pem")
s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
s.serve_forever()
""",
    "server.js": """const f = require('fs');
const o = {cert: f.readFileSync('/t/c.pem'), key: f.readFileSync('/t/k.pem')};
require('https').createServer(o, (q, r) => r.end('ok')).listen(443);
""",
    "rabbitmq.conf": """listeners.tcp = none
listeners.ssl.default = 443
ssl_options.certfile = /t/c.pem
ssl_options.keyfile = /t/k.pem
ssl_options.cacertfile = /t/c.pem
ssl_options.verify = verify_none
""",
}


@dataclass(frozen=True)
class Setup:
    """How to get TLS out of an image. {t} is the directory with FILES."""

    command: str = ""
    options: str = "--user 0"
    port: int = 443
    starttls: str = ""  # the target's scheme, for servers that begin in plain text


NGINX = Setup(options="-v {t}/nginx.conf:/etc/nginx/conf.d/t.conf:ro")
REDIS = (
    "--port 0 --tls-port 443 --tls-cert-file /t/c.pem --tls-key-file /t/k.pem "
    "--tls-ca-cert-file /t/c.pem --tls-auth-clients no --protected-mode no"
)
SETUPS = {
    "nginx": NGINX,
    "openresty/openresty": NGINX,
    "httpd": Setup("httpd-foreground -c 'Include /t/httpd.conf'"),
    "php": Setup(
        options="-v {t}/apache.conf:/etc/apache2/sites-enabled/t.conf:ro --entrypoint /t/php.sh"
    ),
    "haproxy": Setup("haproxy -f /t/haproxy.cfg"),
    "redis": Setup(f"redis-server {REDIS}"),
    "valkey/valkey": Setup(f"valkey-server {REDIS}"),
    "memcached": Setup("memcached -u root -Z -p 443 -o ssl_chain_cert=/t/c.pem,ssl_key=/t/k.pem"),
    "eclipse-mosquitto": Setup("mosquitto -c /t/mosquitto.conf"),
    "mongo": Setup(
        "mongod --bind_ip_all --port 443 --tlsMode requireTLS --tlsCertificateKeyFile /t/both.pem "
        "--tlsCAFile /t/c.pem --tlsAllowConnectionsWithoutCertificates"
    ),
    "rabbitmq": Setup(options="--user 0 -v {t}/rabbitmq.conf:/etc/rabbitmq/conf.d/90-tls.conf:ro"),
    "python": Setup("python /t/server.py"),
    "node": Setup("node /t/server.js"),
    "caddy": Setup("caddy run --config /t/Caddyfile --adapter caddyfile"),
    "traefik": Setup("--providers.file.filename=/t/traefik.yml --entrypoints.w.address=:443"),
    "envoyproxy/envoy": Setup("-c /t/envoy.yaml", "--user 0 -e ENVOY_UID=0"),
    # These two make a certificate of their own.
    "mysql": Setup(options="-e MYSQL_RANDOM_ROOT_PASSWORD=1", port=3306, starttls="mysql"),
    "mariadb": Setup(options="-e MARIADB_RANDOM_ROOT_PASSWORD=1", port=3306, starttls="mysql"),
    "postgres": Setup(
        options="-e POSTGRES_PASSWORD=unused -e POSTGRES_HOST_AUTH_METHOD=reject "
        "--entrypoint /t/postgres.sh",
        port=5432,
        starttls="postgres",
    ),
}
IMAGES = [
    "nginx:latest",
    "nginx:1.30",
    "nginx:1.29",
    "nginx:1.28",
    "nginx:alpine",
    "httpd:2.4",
    "httpd:2.4-alpine",
    "haproxy:latest",
    "haproxy:3.2",
    "haproxy:3.0",
    "haproxy:lts-alpine",
    "openresty/openresty:bookworm-fat",
    "php:8.4-apache",
    "python:3.13-slim",
    "node:24-slim",
    "redis:8",
    "redis:8-alpine",
    "redis:7.4",
    "valkey/valkey:9",
    "valkey/valkey:8",
    "memcached:1.6",
    "mongo:8",
    "rabbitmq:4",
    "eclipse-mosquitto:2",
    "caddy:2",
    "traefik:3",
    "envoyproxy/envoy:v1.40-latest",
]


def name(image: str) -> str:
    """The repository, without tag or digest."""
    return image.partition("@")[0].partition(":")[0]


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)  # noqa: S603, S607
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-300:])
    return done.stdout.strip()


def prepare(folder: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder(who, who, key.public_key(), x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    secret = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    files = {**FILES, "c.pem": cert, "k.pem": secret, "both.pem": cert + secret}
    for file, text in files.items():
        (folder / file).write_text(text)
        (folder / file).chmod(0o755)
    folder.chmod(0o755)  # some images start as a user of their own


def _wait(attempt: Callable[[], object], what: str) -> None:
    deadline = time.monotonic() + START_S
    while True:
        try:
            attempt()
            return
        except OSError as exc:
            if time.monotonic() > deadline:
                raise RuntimeError(f"no {what} after {START_S:.0f} s: {exc}") from None
            time.sleep(0.3)


def wait_for_port(address: str, port: int) -> None:
    """For databases: while they set themselves up they listen on no port."""

    def attempt() -> None:
        socket.create_connection((address, port), 2).close()

    _wait(attempt, "open port")


def wait_for_tls(address: str, port: int) -> None:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    def attempt() -> None:
        with socket.create_connection((address, port), 2) as raw, context.wrap_socket(raw):
            pass

    _wait(attempt, "TLS")


def scan(address: str, folder: Path) -> dict[str, Any]:
    scope, out = folder / f"{address}.toml", folder / f"{address}.json"
    scope.write_text(
        f'version = 1\nname = "own containers"\nconnections_per_minute = 6000\n'
        f'audit_log = "{address}.jsonl"\n'
        f'[[target]]\nhost = "{address}"\nports = [443]\nallow = ["discovery"]\n'
    )
    argv = [sys.executable, "-m", "pqlatte", "scan", f"{address}:443", "-p", "tls-server-library"]
    argv += ["-s", str(scope), "-f", "json", "-o", str(out)]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)  # noqa: S603
    if done.returncode not in (0, 4):
        raise RuntimeError(f"scan ended with {done.returncode}: {done.stderr.strip()[-300:]}")
    run: dict[str, Any] = json.loads(out.read_text())["runs"][0]
    return run


def clients(run: dict[str, Any]) -> str:
    got = run["verdict"]["per_peer"]
    without = [peer for peer, v in got.items() if v not in ("negotiated", "verified")]
    if not without:
        return "all"
    return "none" if len(without) == len(got) else "all but " + ", ".join(without)


def library(run: dict[str, Any]) -> str:
    found: dict[str, Any]
    failed = [c["summary"] for c in run["checks"] if c["outcome"] == "failed"]
    if failed:
        return "**wrong**: " + "; ".join(failed)
    unchecked = [c["summary"] for c in run["checks"] if c["kind"] == "error"]
    if unchecked:
        reason = unchecked[0].removeprefix("server library: ").partition(": ")[0]
        return re.sub(r" \((pid|harness) [^)]*\)+", "", reason)
    (found,) = (c for c in run["checks"] if c["kind"] == "library")
    version = found["summary"].rpartition(", ")[2].replace("openssl-", "OpenSSL ")
    return f"**correct**: {version}, `{found['artifact_sha256'][:12]}`"


@contextmanager
def started(image: str, folder: Path) -> Iterator[tuple[str, str]]:
    """The address of a container that speaks TLS, and the digest of its image."""
    setup = SETUPS[name(image)]
    docker("pull", "-q", image)
    digest = docker("image", "inspect", "-f", "{{index .RepoDigests 0}}", image)
    options = shlex.split(setup.options.format(t=folder))
    mount = ["-v", f"{folder}:/t:ro"]
    container = docker("run", "-d", *mount, *options, image, *shlex.split(setup.command))
    try:
        where = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        address = docker("inspect", "-f", where, container)
        (wait_for_port if setup.starttls else wait_for_tls)(address, setup.port)
        yield address, digest
    finally:
        docker("rm", "-f", "-v", container)


def examine(image: str, folder: Path) -> tuple[str, str]:
    """The table row of an image and its full digest."""
    try:
        with started(image, folder) as (address, digest):
            run = scan(address, folder)
        return f"| `{image}` | {clients(run)} | {library(run)} |", digest
    except (RuntimeError, KeyError) as exc:
        return f"| `{image}` | not tested | {type(exc).__name__}: {exc} |", image


def main(images: list[str]) -> None:
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        prepare(Path(tmp))
        rows, digests = zip(*pool.map(lambda i: examine(i, Path(tmp)), images), strict=True)
    print(
        "| Image | Clients that get ML-KEM | ML-KEM of the loaded OpenSSL |",
        "|---|---|---|",
        sep="\n",
    )
    print(*rows, "", *digests, sep="\n")


if __name__ == "__main__":
    main(sys.argv[1:] or IMAGES)
