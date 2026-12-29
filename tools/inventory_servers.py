#!/usr/bin/env python3
"""Compare tls-inventory and ssh-inventory with what real servers accept.

    python tools/inventory_servers.py [NAME ...]

Starts servers from Docker Hub images and from Ubuntu packages, asks each of them with the
pack and with tools/inventory_truth.py, which shares no code with OpenSSL or OpenSSH, and
prints the tables of docs/research/inventory-servers.md. Without arguments: all of them, which
takes a few minutes and about 5 GB of images.

Needs Docker, and PQLATTE_OPENSSL and PQLATTE_SSH as the packs do. Nothing is published on the
host, and the containers are removed again. The images built from packages stay, as
pqlatte-inventory/ubuntu:*.
"""

import json
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))

import inventory_truth as truth
import server_images

BUILT = "pqlatte-inventory/ubuntu"
_COMMON = "openssh-server dropbear-bin gnutls-bin openssl"
PACKAGES = {
    "16.04": "openssh-server dropbear gnutls-bin openssl",
    "18.04": _COMMON,
    "20.04": _COMMON,
    "22.04": _COMMON,
    "24.04": f"{_COMMON} lighttpd lighttpd-mod-mbedtls lighttpd-mod-nss "
    "proftpd-core proftpd-mod-crypto",
    "26.04": f"{_COMMON} lighttpd lighttpd-mod-openssl lighttpd-mod-gnutls lighttpd-mod-mbedtls "
    "python3-asyncssh python3-paramiko python3-twisted python3-bcrypt erlang-ssh",
}
_NGINX = (
    "listen {port} ssl;"
    "ssl_certificate /t/rsa.pem;ssl_certificate_key /t/rsa.key;"
    "ssl_certificate /t/c.pem;ssl_certificate_key /t/k.pem;"
)
_ALL = "ssl_ciphers ALL:COMPLEMENTOFALL{level};ssl_prefer_server_ciphers on;"
_TOMCAT = """<Server port="-1"><Service name="C">
<Connector port="443" SSLEnabled="true" scheme="https" secure="true"
 protocol="org.apache.coyote.http11.Http11NioProtocol"><SSLHostConfig protocols="all">
<Certificate certificateFile="/t/rsa.pem" certificateKeyFile="/t/rsa.key" type="RSA"/>
</SSLHostConfig></Connector>
<Engine name="C" defaultHost="localhost"><Host name="localhost" appBase="webapps"/></Engine>
</Service></Server>
"""
FILES = {
    "all.conf": f"server{{{_NGINX.format(port=443)}{_ALL.format(level=':@SECLEVEL=0')}"
    "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;}",
    # OpenSSL 1.1.0 of nginx 1.14 knows neither TLS 1.3 nor, in ssl_ciphers, @SECLEVEL.
    "all-old.conf": f"server{{{_NGINX.format(port=443)}{_ALL.format(level='')}"
    "ssl_protocols SSLv3 TLSv1 TLSv1.1 TLSv1.2;}",
    "server.xml": _TOMCAT,
    "lighttpd.sh": """#!/bin/sh
printf 'server.document-root="/tmp"\\nserver.port=443\\nserver.modules=("mod_%s")
ssl.engine="enable"\\nssl.pemfile="/t/rsa-both.pem"\\n' "$1" > /tmp/l.conf
exec lighttpd -D -f /tmp/l.conf
""",
    "gnutls.sh": """#!/bin/sh
exec gnutls-serv -q -p 443 --http --x509certfile /t/rsa.pem --x509keyfile /t/rsa.key "$@" \\
  < /dev/null
""",
    "s_server.sh": """#!/bin/sh
exec openssl s_server -quiet -accept 443 -www -cert /t/rsa.pem -key /t/rsa.key \\
  -dcert /t/c.pem -dkey /t/k.pem "$@"
""",
    "sshd.sh": """#!/bin/sh
mkdir -p /run/sshd /var/run/sshd
ssh-keygen -A > /dev/null 2>&1
exec "$(command -v sshd)" -D -e "$@"
""",
    # Everything this sshd can do, with a DSA key if it still can.
    "sshd-all.sh": """#!/bin/sh
list() { ssh -Q "$1" 2>/dev/null | paste -sd, -; }
key=/etc/ssh/ssh_host_dsa_key
[ -f $key ] || ssh-keygen -q -N '' -t dsa -f $key 2>/dev/null
sigs=$({ ssh -Q key-sig 2>/dev/null || ssh -Q key; } | grep -v -e cert -e webauthn -e ^sk- |
  paste -sd, -)
for k in rsa dsa ecdsa ed25519; do
  [ -f /etc/ssh/ssh_host_${k}_key ] && set -- "$@" -h /etc/ssh/ssh_host_${k}_key
done
exec /t/sshd.sh -f /dev/null "$@" -o "KexAlgorithms=$(list kex)" -o "Ciphers=$(list cipher)" \\
  -o "MACs=$(list mac)" -o "HostKeyAlgorithms=$sigs"
""",
    "dropbear.sh": "#!/bin/sh\nmkdir -p /etc/dropbear\nexec dropbear -R -F -E -p 22\n",
    "proftpd.sh": """#!/bin/sh
ssh-keygen -A > /dev/null
mkdir -p /run/proftpd
printf 'ModulePath /usr/lib/proftpd\\nLoadModule mod_sftp.c\\nServerName t\\nPort 22
ServerType standalone\\nUser nobody\\nGroup nogroup\\nUseIPv6 off\\nSFTPEngine on\\n' > /tmp/p.conf
for k in rsa ecdsa ed25519; do
  ssh-keygen -p -m PEM -N '' -f /etc/ssh/ssh_host_${k}_key > /dev/null
  echo "SFTPHostKey /etc/ssh/ssh_host_${k}_key" >> /tmp/p.conf
done
exec proftpd -n -c /tmp/p.conf
""",
    "serve_asyncssh.py": """import asyncio, asyncssh
async def main():
    kinds = "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256"
    keys = [asyncssh.generate_private_key(k) for k in kinds]
    await asyncssh.listen("", 22, server_host_keys=keys)
    await asyncio.Event().wait()
asyncio.run(main())
""",
    "serve_paramiko.py": """import paramiko, socket, threading
keys = paramiko.RSAKey.generate(2048), paramiko.ECDSAKey.generate()
s = socket.create_server(("", 22))
while True:
    t = paramiko.Transport(s.accept()[0])
    for k in keys:
        t.add_server_key(k)
    t.start_server(threading.Event(), paramiko.ServerInterface())
""",
    "serve_twisted.py": """from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from twisted.conch.ssh import factory, keys
from twisted.internet import reactor
r = keys.Key(rsa.generate_private_key(65537, 2048))
e = keys.Key(ed25519.Ed25519PrivateKey.generate())
class F(factory.SSHFactory):
    publicKeys = {b"ssh-rsa": r.public(), b"ssh-ed25519": e.public()}
    privateKeys = {b"ssh-rsa": r, b"ssh-ed25519": e}
    def getPrimes(self):
        return None
reactor.listenTCP(22, F())
reactor.run()
""",
    "erlang.sh": """#!/bin/sh
ssh-keygen -A > /dev/null
mkdir -p /tmp/s && cp /etc/ssh/ssh_host_*_key /tmp/s
exec erl -noinput -eval \\
  'ssh:start(),{ok,_}=ssh:daemon(22,[{system_dir,"/tmp/s"}]),receive x->ok end.'
""",
    "gitea.ini": """[server]
START_SSH_SERVER = true
SSH_LISTEN_PORT = 2222
APP_DATA_PATH = /tmp/g
[database]
DB_TYPE = sqlite3
PATH = /tmp/g/x.db
[security]
INSTALL_LOCK = true
""",
    "gitea.sh": """#!/bin/sh
mkdir -p /tmp/g && cp /t/gitea.ini /tmp/g
export GITEA_WORK_DIR=/tmp/g
exec gitea web -c /tmp/g/gitea.ini
""",
}


@dataclass(frozen=True)
class Server:
    image: str
    command: str = ""
    options: str = "--user 0"
    port: int = 443
    starttls: str = ""

    @property
    def protocol(self) -> str:
        return "ssh" if self.port in (22, 2222) else "tls"


def _image(image: str) -> Server:
    """With the settings of tools/server_images.py: an ECDSA certificate, defaults else."""
    setup = server_images.SETUPS[server_images.name(image)]
    return Server(image, setup.command, setup.options, setup.port, setup.starttls)


def _ubuntu(release: str, command: str, port: int = 443) -> Server:
    return Server(f"{BUILT}:{release}", command, port=port)


def _nginx(image: str, conf: str) -> Server:
    return Server(image, options=f"-v {{t}}/{conf}:/etc/nginx/conf.d/default.conf:ro")


def _tomcat(tag: str) -> Server:
    options = "--user 0 -v {t}/server.xml:/usr/local/tomcat/conf/server.xml:ro"
    return Server(f"tomcat:{tag}", options=options)


_MANY_ERRORS = "--max-connect-errors=100000000"  # else MySQL shuts us out after 100
_LEVEL_0 = "-cipher ALL:COMPLEMENTOFALL:@SECLEVEL=0"
_EVERYTHING = "NORMAL:+VERS-ALL:+CIPHER-ALL:+MAC-ALL:+KX-ALL:+GROUP-ALL"
SERVERS = {
    **{
        i: _image(i)
        for i in (
            "nginx:latest",
            "nginx:alpine",
            "httpd:2.4",
            "httpd:2.4.39",
            "haproxy:latest",
            "haproxy:lts-alpine",
            "caddy:2",
            "traefik:3",
            "envoyproxy/envoy:v1.40-latest",
            "redis:8",
            "node:24-slim",
            "python:3.13-slim",
            "mongo:8",
            "rabbitmq:4",
            "eclipse-mosquitto:2",
            "postgres:18",
        )
    },
    "nginx:latest, everything on": _nginx("nginx:latest", "all.conf"),
    "nginx:1.14, everything on": _nginx("nginx:1.14", "all-old.conf"),
    "mysql:8.4": Server(
        "mysql:8.4", _MANY_ERRORS, "-e MYSQL_RANDOM_ROOT_PASSWORD=1", 3306, "mysql"
    ),
    "mariadb:lts": Server(
        "mariadb:lts", _MANY_ERRORS, "-e MARIADB_RANDOM_ROOT_PASSWORD=1", 3306, "mysql"
    ),
    "Tomcat 10.1, Java 25": _tomcat("10.1-jre25-temurin-noble"),
    "Tomcat 9, Java 17": _tomcat("9-jre17"),
    "lighttpd, OpenSSL, Ubuntu 26.04": _ubuntu("26.04", "/t/lighttpd.sh openssl"),
    "lighttpd, GnuTLS, Ubuntu 26.04": _ubuntu("26.04", "/t/lighttpd.sh gnutls"),
    "lighttpd, Mbed TLS, Ubuntu 26.04": _ubuntu("26.04", "/t/lighttpd.sh mbedtls"),
    "lighttpd, Mbed TLS, Ubuntu 24.04": _ubuntu("24.04", "/t/lighttpd.sh mbedtls"),
    "lighttpd, NSS, Ubuntu 24.04": _ubuntu("24.04", "/t/lighttpd.sh nss"),
    **{f"gnutls-serv, Ubuntu {r}": _ubuntu(r, "/t/gnutls.sh") for r in PACKAGES},
    "gnutls-serv, everything on, Ubuntu 20.04": _ubuntu(
        "20.04", f"/t/gnutls.sh --priority {_EVERYTHING}"
    ),
    "s_server, everything on, Ubuntu 16.04": _ubuntu(
        "16.04", "/t/s_server.sh -cipher ALL:COMPLEMENTOFALL"
    ),
    "s_server, everything on, Ubuntu 18.04": _ubuntu("18.04", f"/t/s_server.sh -4 {_LEVEL_0}"),
    **{f"OpenSSH, Ubuntu {r}": _ubuntu(r, "/t/sshd.sh", 22) for r in PACKAGES},
    **{f"OpenSSH, everything on, Ubuntu {r}": _ubuntu(r, "/t/sshd-all.sh", 22) for r in PACKAGES},
    **{f"Dropbear, Ubuntu {r}": _ubuntu(r, "/t/dropbear.sh", 22) for r in PACKAGES},
    "linuxserver/openssh-server": Server(
        "linuxserver/openssh-server:latest", options="", port=2222
    ),
    "Gitea 1.25, Go": Server(
        "gitea/gitea:1.25", options="--user 1000 --entrypoint /t/gitea.sh", port=2222
    ),
    "ProFTPD mod_sftp, Ubuntu 24.04": _ubuntu("24.04", "/t/proftpd.sh", 22),
    "Erlang, Ubuntu 26.04": _ubuntu("26.04", "/t/erlang.sh", 22),
    "AsyncSSH, Ubuntu 26.04": _ubuntu("26.04", "python3 /t/serve_asyncssh.py", 22),
    "Paramiko, Ubuntu 26.04": _ubuntu("26.04", "python3 /t/serve_paramiko.py", 22),
    "Twisted, Ubuntu 26.04": _ubuntu("26.04", "python3 /t/serve_twisted.py", 22),
}


def prepare(folder: Path) -> None:
    """The files of server_images, which have an ECDSA certificate, and ours with RSA."""
    server_images.prepare(folder)
    argv = shlex.split("openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=t")
    argv += ["-keyout", str(folder / "rsa.key"), "-out", str(folder / "rsa.pem")]
    subprocess.run(argv, check=True, capture_output=True)  # noqa: S603
    both = (folder / "rsa.pem").read_text() + (folder / "rsa.key").read_text()
    for file, text in {**FILES, "rsa-both.pem": both}.items():
        (folder / file).write_text(text)
        (folder / file).chmod(0o755)
    (folder / "rsa.key").chmod(0o644)  # some servers start as a user of their own


def build(release: str) -> None:
    lines = [
        f"FROM ubuntu:{release}",
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq"
        f" --no-install-recommends {PACKAGES[release]}",
    ]
    argv = ["docker", "build", "-q", "--network", "host", "-t", f"{BUILT}:{release}"]
    argv += ["--build-arg", "http_proxy", "--build-arg", "https_proxy", "-"]
    done = subprocess.run(  # noqa: S603
        argv, input="\n".join(lines), capture_output=True, text=True, check=False
    )
    if done.returncode:
        raise RuntimeError(done.stderr[-500:])


@contextmanager
def started(server: Server, folder: Path) -> Iterator[str]:
    """The address of a container that listens."""
    options = shlex.split(server.options.format(t=folder))
    argv = ["run", "-d", "-v", f"{folder}:/t:ro", *options, server.image]
    container = server_images.docker(*argv, *shlex.split(server.command))
    try:
        where = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        address = server_images.docker("inspect", "-f", where, container)
        if not address:
            raise RuntimeError(server_images.docker("logs", container)[-300:] or "it ended")
        server_images.wait_for_port(address, server.port)
        time.sleep(1)  # Dropbear and Paramiko listen a moment before they answer
        yield address
    finally:
        server_images.docker("rm", "-f", "-v", container)


def scan(server: Server, address: str, folder: Path) -> list[dict[str, Any]]:
    """The checks of the inventory pack, over the command line and with a scope file."""
    scope, out = folder / f"{address}.toml", folder / f"{address}.json"
    scope.write_text(
        f'version = 1\nname = "own containers"\nconnections_per_minute = 600\n'
        f'audit_log = "{address}.jsonl"\n'
        f'[[target]]\nhost = "{address}"\nports = [{server.port}]\n'
        'allow = ["discovery", "active"]\n'
    )
    target = f"{server.starttls}://" if server.starttls else ""
    out.unlink(missing_ok=True)  # Docker gives an address to one container after another
    argv = [sys.executable, "-m", "pqlatte", "scan", f"{target}{address}:{server.port}"]
    argv += ["-p", f"{server.protocol}-inventory", "-s", str(scope), "-f", "json", "-o", str(out)]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)  # noqa: S603
    if not out.exists():
        raise RuntimeError(f"scan ended with {done.returncode}: {done.stderr.strip()[-300:]}")
    run = json.loads(out.read_text())["runs"][0]
    if run["error"]:
        raise RuntimeError(run["error"])
    checks: list[dict[str, Any]] = run["checks"]
    return checks


def examine(name: str, folder: Path) -> str:
    """One row: what the server accepts, how it refuses, and where the pack is wrong."""
    server = SERVERS[name]
    try:
        with started(server, folder) as address:
            if server.protocol == "ssh":
                software, lists = truth.ssh(address, server.port)
                facts = [software.removeprefix("SSH-2.0-"), *(str(len(x)) for x in lists.values())]
                known: dict[str, Any] = lists
            else:
                known, refusals = truth.tls(address, server.port, server.starttls)
                facts = [str(len(x)) if x else "-" for x in known.values()]
                facts.append("; ".join(dict.fromkeys(r for r in refusals.values() if r)))
            wrong = truth.differences(scan(server, address, folder), known)
    except (RuntimeError, OSError, ValueError) as exc:
        return f"| {name} | not tested: {type(exc).__name__}: {exc} |"
    return f"| {' | '.join([name, *facts, '; '.join(wrong) or 'same'])} |"


def main(names: list[str]) -> None:
    for release in PACKAGES:
        if any(SERVERS[n].image == f"{BUILT}:{release}" for n in names):
            build(release)
    with tempfile.TemporaryDirectory() as tmp:
        prepare(Path(tmp))
        Path(tmp).chmod(0o755)
        with ThreadPoolExecutor(4) as pool:
            for row in pool.map(lambda n: examine(n, Path(tmp)), names):
                print(row, flush=True)


if __name__ == "__main__":
    main(sys.argv[1:] or list(SERVERS))
