"""SSH key exchange observations.

In SSH the client's KexAlgorithms order decides: the server takes the first
client algorithm it also supports. So "supported but not negotiated" in SSH
means a PQ-capable server meets a client whose PQ choices it does not share,
and both fall back to a classical exchange.
"""

import re

from pqlatte.tls import Observation

# PQ/T hybrid key exchanges: the three of RFC 10042 and OpenSSH's sntrup761.
# sntrup761 is not a NIST algorithm;
# whether it satisfies a policy (FIPS 203, CNSA 2.0) is a separate question.
PQ_KEX = frozenset(
    {
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "mlkem1024nistp384-sha384",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    }
)

_PROBE_LINE = re.compile(r"^ok=(?P<ok>[01]) kex=(?P<kex>\S+)$")


def parse_probe(line: str, peer_profile: str, offered: tuple[str, ...]) -> Observation:
    """Parse one ``ok=<0|1> kex=<name|->`` line from the SSH lab probe."""
    m = _PROBE_LINE.fullmatch(line.strip())
    if m is None:
        raise ValueError(f"unparseable probe output: {line!r}")
    kex = m["kex"]
    return Observation(
        peer_profile=peer_profile,
        offered=offered,
        ok=m["ok"] == "1",
        group=None if kex == "-" else kex,
        engine="openssh-ssh",
        pq_names=PQ_KEX,
    )
