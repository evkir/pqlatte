"""CycloneDX 1.7 CBOM: the cryptography a scan saw in use.

Only observed facts go in. An endpoint is listed once a handshake with it
completed, with the key exchanges it actually selected, the certificates it sent
and the suites and host keys it accepted; a library is listed with the parameter
sets a check ran on. What a scan does not look at is missing, so the composition
is always marked incomplete.
"""

import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any

from pqlatte import fo, mldsa, slhdsa
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.packs import Surface
from pqlatte.pki import Certificate
from pqlatte.report import INFORMATION_URI, PackRun, Report
from pqlatte.tls import canonical
from pqlatte.tls_suites import Suite
from pqlatte.vuln import Vulnerability

SPEC_VERSION = "1.7"
SCHEMA = "http://cyclonedx.org/schema/bom-1.7.schema.json"

Json = dict[str, Any]

_PROTOCOLS: dict[Surface, tuple[str, str, str]] = {
    Surface.TLS: ("tls", "1.3", "TLS 1.3"),
    Surface.SSH: ("ssh", "2.0", "SSH 2.0"),
}


@dataclass(frozen=True)
class _Algorithm:
    name: str
    properties: Json
    parts: tuple[str, ...] = ()

    @property
    def ref(self) -> str:
        return f"algorithm:{self.name}"


def _ecdh(name: str, curve: str) -> _Algorithm:
    return _Algorithm(
        name,
        {
            "primitive": "key-agree",
            "algorithmFamily": "ECDH",
            "ellipticCurve": curve,
            "cryptoFunctions": ["keygen", "keyderive"],
            "nistQuantumSecurityLevel": 0,
        },
    )


def _ffdh(bits: str) -> _Algorithm:
    return _Algorithm(
        f"ffdhe{bits}",
        {
            "primitive": "key-agree",
            "algorithmFamily": "FFDH",
            "parameterSetIdentifier": bits,
            "cryptoFunctions": ["keygen", "keyderive"],
            "nistQuantumSecurityLevel": 0,
        },
    )


_KEM_FUNCTIONS = ["keygen", "encapsulate", "decapsulate"]
# FIPS 203, section 8: the security category of each parameter set.
_ML_KEM_CATEGORY = {512: 1, 768: 3, 1024: 5}


def _ml_kem(level: int) -> _Algorithm:
    return _Algorithm(
        f"ML-KEM-{level}",
        {
            "primitive": "kem",
            "algorithmFamily": "ML-KEM",
            "parameterSetIdentifier": str(level),
            "cryptoFunctions": _KEM_FUNCTIONS,
            "nistQuantumSecurityLevel": _ML_KEM_CATEGORY[level],
        },
    )


def _kem_without_category(name: str, parameter_set: str) -> _Algorithm:
    """A KEM NIST did not standardise: no family in CycloneDX and no category."""
    return _Algorithm(
        name,
        {
            "primitive": "kem",
            "parameterSetIdentifier": parameter_set,
            "cryptoFunctions": _KEM_FUNCTIONS,
        },
    )


def _hybrid(name: str, kem: _Algorithm, classical: _Algorithm) -> _Algorithm:
    properties: Json = {"primitive": "combiner", "cryptoFunctions": _KEM_FUNCTIONS}
    if "nistQuantumSecurityLevel" in kem.properties:
        properties["nistQuantumSecurityLevel"] = kem.properties["nistQuantumSecurityLevel"]
    return _Algorithm(name, properties, parts=(kem.name, classical.name))


_X25519 = _ecdh("x25519", "other/Curve25519")
_P256 = _ecdh("secp256r1", "secg/secp256r1")
_P384 = _ecdh("secp384r1", "secg/secp384r1")
_SNTRUP761 = _kem_without_category("sntrup761", "761")

_KNOWN: dict[str, _Algorithm] = {
    a.name: a
    for a in (
        _X25519,
        _P256,
        _P384,
        _ecdh("secp521r1", "secg/secp521r1"),
        _ecdh("x448", "other/Curve448"),
        *(_ecdh(f"brainpoolP{n}r1tls13", f"brainpool/brainpoolP{n}r1") for n in (256, 384, 512)),
        *(_ffdh(b) for b in ("2048", "3072", "4096", "6144", "8192")),
        *(_ml_kem(n) for n in _ML_KEM_CATEGORY),
        _SNTRUP761,
        _hybrid("X25519MLKEM768", _ml_kem(768), _X25519),
        _hybrid("SecP256r1MLKEM768", _ml_kem(768), _P256),
        _hybrid("SecP384r1MLKEM1024", _ml_kem(1024), _P384),
        _hybrid("mlkem768x25519-sha256", _ml_kem(768), _X25519),
        _hybrid("mlkem768nistp256-sha256", _ml_kem(768), _P256),
        _hybrid("mlkem1024nistp384-sha384", _ml_kem(1024), _P384),
        _hybrid("sntrup761x25519-sha512", _SNTRUP761, _X25519),
    )
}
# Engine and protocol names for the same algorithm.
_ALIASES = {
    "X25519": "x25519",
    "X448": "x448",
    "MLKEM512": "ML-KEM-512",
    "MLKEM768": "ML-KEM-768",
    "MLKEM1024": "ML-KEM-1024",
    "curve25519-sha256": "x25519",
    "curve25519-sha256@libssh.org": "x25519",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
}


# FIPS 204 and FIPS 205: the security category of each parameter set.
_PQ_SIGNATURE_CATEGORY = {"44": 2, "65": 3, "87": 5, "128": 1, "192": 3, "256": 5}
_SIGNATURE_FAMILY = {
    "RSA": "RSASSA-PKCS1",
    "RSA-PSS": "RSASSA-PSS",
    "ECDSA": "ECDSA",
    "EC": "ECDSA",
    "Ed25519": "EdDSA",
    "Ed448": "EdDSA",
}


def _signature_algorithm(name: str, family: str) -> _Algorithm:
    """A certificate's key or signature algorithm; ``family`` is pki's name for it."""
    properties: Json = {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]}
    for pq in ("ML-DSA", "SLH-DSA"):
        if family.startswith(pq):
            parameter_set = family.removeprefix(f"{pq}-")
            properties["algorithmFamily"] = pq
            properties["parameterSetIdentifier"] = parameter_set
            size = parameter_set.rpartition("-")[2].rstrip("sf")
            properties["nistQuantumSecurityLevel"] = _PQ_SIGNATURE_CATEGORY[size]
            return _Algorithm(name, properties)
    if family == "unknown":
        return _Algorithm(name, {"primitive": "unknown"})
    properties["nistQuantumSecurityLevel"] = 0
    if family in _SIGNATURE_FAMILY:
        properties["algorithmFamily"] = _SIGNATURE_FAMILY[family]
    return _Algorithm(name, properties)


# openssl ciphers -V name -> family, primitive, mode, name in the BOM.
_CIPHERS: dict[str, tuple[str, str, str | None, str]] = {
    "AESGCM": ("AES", "ae", "gcm", "AES-{}-GCM"),
    "AESCCM": ("AES", "ae", "ccm", "AES-{}-CCM"),
    "AESCCM8": ("AES", "ae", "ccm", "AES-{}-CCM-8"),
    "AES": ("AES", "block-cipher", "cbc", "AES-{}-CBC"),
    "CHACHA20/POLY1305": ("ChaCha20", "ae", None, "ChaCha20-Poly1305"),
    "Camellia": ("CAMELLIA", "block-cipher", "cbc", "Camellia-{}-CBC"),
    "ARIAGCM": ("ARIA", "ae", "gcm", "ARIA-{}-GCM"),
    "SEED": ("SEED", "block-cipher", "cbc", "SEED-CBC"),
    "3DES": ("3DES", "block-cipher", "cbc", "3DES-CBC"),
    "RC4": ("RC4", "stream-cipher", None, "RC4"),
}
_RSA_TRANSPORT = _Algorithm(
    "RSA key transport",
    {
        "primitive": "pke",
        "algorithmFamily": "RSAES-PKCS1",
        "cryptoFunctions": ["encrypt", "decrypt"],
        "nistQuantumSecurityLevel": 0,
    },
)


# ssh key type prefix -> pki's name for the family
_HOST_KEYS = {"RSA": "RSA", "ecdsa-": "ECDSA", "ssh-ed25519": "Ed25519", "ssh-ed448": "Ed448"}


def _host_key(name: str) -> _Algorithm:
    family = next((f for prefix, f in _HOST_KEYS.items() if name.startswith(prefix)), "unknown")
    return _signature_algorithm(name, family)


def _suite_algorithms(suite: Suite) -> list[_Algorithm]:
    """The parts a suite fixes: its cipher, and RSA if the key travels under it."""
    out = [_RSA_TRANSPORT] if suite.key_exchange == "RSA" else []
    if suite.cipher in _CIPHERS:
        family, primitive, mode, pattern = _CIPHERS[suite.cipher]
        bits = suite.encryption.partition("(")[2].rstrip(")")
        properties: Json = {"primitive": primitive, "algorithmFamily": family}
        if "{}" in pattern:
            properties["parameterSetIdentifier"] = bits
        if mode is not None:
            properties["mode"] = mode
        properties["cryptoFunctions"] = ["encrypt", "decrypt"]
        out.append(_Algorithm(pattern.format(bits), properties))
    return out


def _algorithm(name: str) -> _Algorithm:
    name = _ALIASES.get(name, canonical(name))
    return _KNOWN.get(name) or _Algorithm(name, {"primitive": "unknown"})


def _library_algorithm(ev: Evidence) -> _Algorithm | None:
    """The parameter set a check ran on; None if a pack does not say."""
    name, level = ev.data.get("scheme"), ev.data.get("level")
    signature_sets = {mldsa.SCHEME: mldsa.LEVELS, slhdsa.SCHEME: slhdsa.SETS}
    if level in signature_sets.get(str(name), ()):
        full = f"{str(name).upper()}-{level}"
        alg = _signature_algorithm(full, full)
        return _Algorithm(
            alg.name, {**alg.properties, "cryptoFunctions": ["keygen", "sign", "verify"]}
        )
    if name not in set(Scheme) or level not in _ML_KEM_CATEGORY or not isinstance(level, int):
        return None
    scheme = Scheme(str(name))
    if scheme is Scheme.MLKEM:
        return _ml_kem(level)
    # Kyber round 3 derives keys differently; it must not be listed as ML-KEM.
    return _kem_without_category(fo.display_name(scheme, level), str(level))


def _property(name: str, value: str) -> Json:
    return {"name": f"pqlatte:{name}", "value": value}


def _endpoint_ref(target: str, surface: Surface, version: str | None = None) -> str:
    """Another protocol version on the same port is another asset."""
    kind, usual, _ = _PROTOCOLS[surface]
    suffix = "" if version in {None, usual} else f"-{version}".replace(" ", "")
    return f"protocol:{kind}{suffix}:{target}"


@dataclass
class _Bom:
    components: dict[str, Json] = field(default_factory=dict)
    depends_on: dict[str, set[str]] = field(default_factory=dict)
    provides: dict[str, set[str]] = field(default_factory=dict)
    vulnerabilities: list[Json] = field(default_factory=list)
    not_covered: list[Json] = field(default_factory=list)

    def add_algorithm(self, alg: _Algorithm) -> str:
        if alg.ref not in self.components:
            self.components[alg.ref] = {
                "type": "cryptographic-asset",
                "bom-ref": alg.ref,
                "name": alg.name,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": alg.properties,
                },
            }
            self.depends_on[alg.ref] = {self.add_algorithm(_algorithm(p)) for p in alg.parts}
        return alg.ref

    def endpoint(
        self, target: str, surface: Surface, assets: Iterable[str], version: str | None = None
    ) -> list[Json]:
        """List ``assets`` (refs) for one endpoint, shared by all packs that reached it.

        Returns the endpoint's properties for the caller to extend.
        """
        kind, usual, label = _PROTOCOLS[surface]
        ref = _endpoint_ref(target, surface, version)
        if version is not None and version != usual:
            label = version if version.startswith("SSL") else f"{kind.upper()} {version}"
        used = self.depends_on.setdefault(ref, set())
        used |= set(assets)
        component = self.components.setdefault(
            ref,
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": f"{label} at {target}",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": kind, "version": version or usual},
                },
                "properties": [_property("target", target)],
            },
        )
        component["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"] = [
            {"type": a.partition(":")[0], "ref": a} for a in sorted(used)
        ]
        props: list[Json] = component["properties"]
        return props

    def add_endpoint(self, run: PackRun, surface: Surface) -> None:
        selected = _selected(e for f in run.findings for e in f.evidence)
        if not selected or run.verdict is None:
            self.skip(run, "no handshake completed")
            return
        v = run.verdict
        groups = [self.add_algorithm(_algorithm(g)) for g in selected]
        props = self.endpoint(run.target, surface, groups)
        props += [
            _property("floor", v.floor.value),
            _property("ceiling", v.ceiling.value),
            _property("complete", str(v.complete).lower()),
        ]
        for f in run.findings:
            # The first evidence is the peer's own handshake, then the forced probe.
            got = "".join(f", selected {g}" for g in _selected(f.evidence[:1]))
            props.append(_property(f"peer:{f.peer_profile}", f.verdict.value + got))

    def add_endpoint_checks(self, run: PackRun, surface: Surface) -> None:
        """Checks of a live server, by group; needs a completed handshake like add_endpoint."""
        selected = _selected(run.checks)
        if not selected:
            self.skip(run, "no handshake completed")
            return
        groups = [self.add_algorithm(_algorithm(g)) for g in selected]
        props = self.endpoint(run.target, surface, groups)
        for ev in run.checks:
            state = "unchecked" if ev.outcome is Outcome.OBSERVED else ev.outcome.value
            subject = ev.data.get("group") or ev.summary
            props.append(_property(f"check:{run.pack}:{subject}", state))
        for vuln in run.vulnerabilities:
            self.add_vulnerability(run, vuln, _endpoint_ref(run.target, surface))

    def add_certificate(self, c: Certificate) -> str:
        ref = f"certificate:{c.sha256}"
        if ref not in self.components:
            key = self.add_algorithm(_signature_algorithm(c.key_name, c.key))
            signature = self.add_algorithm(_signature_algorithm(c.signature_name, c.signature))
            self.depends_on[ref] = {key, signature}
            self.components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": c.subject or f"serial {c.serial}",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "serialNumber": c.serial,
                        "subjectName": c.subject,
                        "issuerName": c.issuer,
                        "notValidBefore": c.not_before.isoformat(),
                        "notValidAfter": c.not_after.isoformat(),
                        "certificateFormat": "X.509",
                        "fingerprint": {"alg": "SHA-256", "content": c.sha256},
                        "relatedCryptographicAssets": [
                            {"type": "algorithm", "ref": a} for a in sorted({key, signature})
                        ],
                    },
                },
                "properties": [
                    _property("key", c.key_name),
                    _property("signature", c.signature_name),
                ],
            }
        return ref

    def add_certificates(self, run: PackRun, surface: Surface) -> None:
        """The chains one endpoint sent, one per client offer."""
        endpoints: dict[str, str] = {}  # client offer -> endpoint
        for ev in run.checks:
            chain = ev.data.get("chain")
            if not isinstance(chain, list):
                continue
            refs = [self.add_certificate(Certificate.model_validate(c)) for c in chain]
            version = str(ev.data["version"]).removeprefix("TLSv").replace("SSLv3", "SSL 3.0")
            profile = str(ev.data["profile"])
            props = self.endpoint(run.target, surface, refs, version)
            props.append(_property(f"check:{run.pack}:{profile}", ev.outcome.value))
            endpoints[profile] = _endpoint_ref(run.target, surface, version)
        if not endpoints:
            self.skip(run, "no certificate received")
            return
        for vuln in run.vulnerabilities:
            self.add_vulnerability(run, vuln, endpoints[str(vuln.evidence[0].data["profile"])])

    def add_suites(self, run: PackRun, surface: Surface) -> None:
        """One endpoint per TLS version the server accepts, with its suites and groups."""
        endpoints: dict[str, str] = {}  # profile -> endpoint
        for ev in run.checks:
            groups = ev.data.get("groups")
            if isinstance(groups, list):
                refs = [self.add_algorithm(_algorithm(str(g))) for g in groups]
                props = self.endpoint(run.target, surface, refs)
                props.append(_property(f"check:{run.pack}:{ev.data['profile']}", ev.outcome.value))
            raw = ev.data.get("suites")
            if not isinstance(raw, list):
                continue
            version = str(ev.data["version"]).removeprefix("TLS ")
            listed = []
            used: set[str] = set()
            for suite in map(Suite.model_validate, raw):
                refs = [self.add_algorithm(a) for a in _suite_algorithms(suite)]
                used |= set(refs)
                listed.append(
                    {"name": suite.name, "algorithms": refs, "identifiers": suite.id.split(",")}
                )
            props = self.endpoint(run.target, surface, used, version)
            props.append(_property(f"check:{run.pack}:{ev.data['profile']}", ev.outcome.value))
            ref = _endpoint_ref(run.target, surface, version)
            protocol = self.components[ref]["cryptoProperties"]["protocolProperties"]
            protocol["cipherSuites"] = listed
            endpoints[str(ev.data["profile"])] = ref
        for vuln in run.vulnerabilities:
            affected = [endpoints[str(e.data["profile"])] for e in vuln.evidence]
            self.add_vulnerability(run, vuln, *affected)

    def add_ssh_lists(self, run: PackRun, surface: Surface) -> None:
        """Host keys the server proved it holds; what it only lists stays a property."""
        keys: list[str] = []
        for ev in run.checks:
            raw = ev.data.get("host_keys")
            for key in raw if isinstance(raw, list) else []:
                if isinstance(key, dict) and key["held"]:
                    keys.append(self.add_algorithm(_host_key(str(key["name"]))))
        props = self.endpoint(run.target, surface, keys)
        for ev in run.checks:
            profile, listed = ev.data["profile"], ev.data["listed"]
            props.append(_property(f"check:{run.pack}:{profile}", ev.outcome.value))
            if isinstance(listed, list):
                props.append(_property(f"listed:{profile}", ",".join(map(str, listed))))
        for vuln in run.vulnerabilities:
            self.add_vulnerability(run, vuln, _endpoint_ref(run.target, surface))

    def add_library(self, run: PackRun) -> None:
        ref = f"library:{run.target}"
        lib = self.components.setdefault(
            ref,
            {
                "type": "library",
                "bom-ref": ref,
                "name": run.checks[0].engine.removeprefix("harness:"),
                "properties": [_property("target", run.target)],
            },
        )
        for ev in run.checks:
            alg = _library_algorithm(ev)
            state = "unchecked" if ev.outcome is Outcome.OBSERVED else ev.outcome.value
            subject = ev.summary if alg is None else alg.name
            check = _property(f"check:{run.pack}:{subject}", state)
            if check not in lib["properties"]:
                lib["properties"].append(check)
            if alg is not None and ev.kind is not EvidenceKind.ERROR:
                self.provides.setdefault(ref, set()).add(self.add_algorithm(alg))
        for vuln in run.vulnerabilities:
            self.add_vulnerability(run, vuln, ref)

    def add_vulnerability(self, run: PackRun, vuln: Vulnerability, *affected: str) -> None:
        failed = [e.summary for e in vuln.evidence if e.outcome is Outcome.FAILED]
        entry: Json = {
            "bom-ref": f"vulnerability:{run.pack}:{vuln.id}:{run.target}",
            "id": vuln.id,
            "source": {"name": "PQLatte", "url": INFORMATION_URI},
            "ratings": [{"severity": vuln.severity.value, "method": "other"}],
            "description": vuln.title,
            "detail": "\n".join(failed),
            "affects": [{"ref": a} for a in affected],
        }
        if vuln.cves:
            entry["references"] = [
                {
                    "id": c,
                    "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{c}"},
                }
                for c in vuln.cves
            ]
        if vuln.references:
            entry["advisories"] = [{"url": u} for u in vuln.references]
        if entry not in self.vulnerabilities:
            self.vulnerabilities.append(entry)

    def skip(self, run: PackRun, why: str) -> None:
        self.not_covered.append(_property(f"not-covered:{run.pack}:{run.target}", why))

    def dependencies(self) -> list[Json]:
        out = []
        for ref in sorted(self.components):
            entry: Json = {"ref": ref}
            if self.depends_on.get(ref):
                entry["dependsOn"] = sorted(self.depends_on[ref])
            if self.provides.get(ref):
                entry["provides"] = sorted(self.provides[ref])
            out.append(entry)
        return out


def _selected(evidence: Iterable[Evidence]) -> list[str]:
    """Key exchanges of completed handshakes (``kex`` is the SSH forced probe's key)."""
    names = (e.data.get("group") or e.data.get("kex") for e in evidence if e.data.get("ok"))
    return [n for n in names if isinstance(n, str)]


def to_cbom(report: Report, surfaces: Mapping[str, frozenset[Surface]]) -> Json:
    """Build the BOM. ``surfaces`` maps each pack in the report to its surfaces."""
    bom = _Bom()
    for run in report.runs:
        surface = next((s for s in _PROTOCOLS if s in surfaces.get(run.pack, ())), None)
        if run.error is not None:
            bom.skip(run, f"pack failed: {run.error}")
        elif run.findings and surface is not None:
            bom.add_endpoint(run, surface)
        elif surface is not None and any(e.kind is EvidenceKind.CERTIFICATE for e in run.checks):
            bom.add_certificates(run, surface)
        elif surface is not None and any(e.data.keys() & {"suites", "groups"} for e in run.checks):
            bom.add_suites(run, surface)
        elif surface is not None and any("listed" in e.data for e in run.checks):
            bom.add_ssh_lists(run, surface)
        elif run.checks and surface is not None:
            bom.add_endpoint_checks(run, surface)
        elif run.checks:
            bom.add_library(run)
        else:
            bom.skip(run, "results have no CBOM mapping")

    metadata: Json = {
        "timestamp": report.finished_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "lifecycles": [{"phase": "discovery"}],
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": report.tool,
                    "version": report.tool_version,
                    "externalReferences": [{"type": "vcs", "url": INFORMATION_URI}],
                }
            ]
        },
    }
    if bom.not_covered:
        metadata["properties"] = bom.not_covered
    refs = sorted(bom.components)
    doc: Json = {
        "$schema": SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": [bom.components[r] for r in refs],
        "dependencies": bom.dependencies(),
        "compositions": [{"aggregate": "incomplete", "assemblies": refs}],
    }
    if bom.vulnerabilities:
        doc["vulnerabilities"] = bom.vulnerabilities
    return doc
