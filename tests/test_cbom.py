import gzip
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from pqlatte import mldsa, slhdsa, tls
from pqlatte.builtin_packs._harness import not_checked
from pqlatte.builtin_packs.ssh_inventory import SshInventoryPack
from pqlatte.builtin_packs.tls_inventory import TlsInventoryPack
from pqlatte.builtin_packs.tls_negotiation import FORCED, capability_evidence
from pqlatte.builtin_packs.tls_x509 import PROFILES as X509_PROFILES
from pqlatte.builtin_packs.tls_x509 import TlsX509Pack
from pqlatte.cbom import _ALIASES, _CIPHERS, _KNOWN, _signature_algorithm, to_cbom
from pqlatte.engines.openssh import HostKey
from pqlatte.engines.openssl import Handshake, PeerCertificates
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.fo import Scheme
from pqlatte.packs import AttackPack, RunContext, Surface
from pqlatte.report import PackRun, Report
from pqlatte.ssh import PQ_KEX
from pqlatte.tls import GROUPS
from pqlatte.tls_suites import TLS13_SUITES, Version
from pqlatte.vuln import Severity, Vulnerability
from tests.fixtures.certs import NOW
from tests.test_ssh_inventory_pack import LEGACY
from tests.test_ssh_inventory_pack import Server as SshServer
from tests.test_tls_inventory_pack import LISTED
from tests.test_tls_inventory_pack import Server as SuiteServer
from tests.test_tls_x509_pack import FakeEngine, saved

FIXTURES = Path(__file__).parent / "fixtures" / "cyclonedx"
SCHEMAS = {
    p.name.removesuffix(".gz"): json.loads(gzip.decompress(p.read_bytes()))
    for p in FIXTURES.glob("*.schema.json.gz")
}
REGISTRY: Registry[Any] = Registry().with_resources(
    (s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values()
)
VALIDATOR = Draft7Validator(
    SCHEMAS["bom-1.7.schema.json"], registry=REGISTRY, format_checker=FormatChecker()
)
SURFACES = {
    "tls": frozenset({Surface.TLS}),
    "ssh": frozenset({Surface.SSH}),
    "kem": frozenset({Surface.KEM}),
    "x509": frozenset({Surface.TLS}),
}
T0 = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
PQ = "X25519MLKEM768"


def cbom(*runs: PackRun) -> dict[str, Any]:
    doc = to_cbom(Report(started_at=T0, finished_at=T0, runs=runs), SURFACES)
    VALIDATOR.validate(doc)
    refs = [c["bom-ref"] for c in doc["components"]]
    refs += [v["bom-ref"] for v in doc.get("vulnerabilities", [])]
    assert len(refs) == len(set(refs))
    edges = [d.get("dependsOn", []) + d.get("provides", []) for d in doc["dependencies"]]
    linked = {r for e in edges for r in e}
    linked |= {a["ref"] for v in doc.get("vulnerabilities", []) for a in v["affects"]}
    assert linked <= set(refs)
    return doc


def component(doc: dict[str, Any], ref: str) -> dict[str, Any]:
    (c,) = [c for c in doc["components"] if c["bom-ref"] == ref]
    return dict(c)


def props(c: dict[str, Any]) -> dict[str, str]:
    return {p["name"].removeprefix("pqlatte:"): p["value"] for p in c.get("properties", [])}


def tls_run(capable: bool | None = True, **selected: str | None) -> PackRun:
    """One finding per peer; None means the handshake did not complete."""
    target = "h:443"
    forced = Handshake(bool(capable), PQ if capable else None, False, "handshake_failure", "")
    proof = None if capable is None else capability_evidence(forced, "e")
    findings = []
    for peer, group in selected.items():
        obs = tls.Observation(
            peer_profile=peer, offered=FORCED.groups, ok=group is not None, group=group
        )
        findings.append(tls.classify(target, obs, capable, proof))
    return PackRun.from_findings("tls", "1", target, findings)


def kem_check(scheme: Scheme, level: int, outcome: Outcome) -> Evidence:
    return Evidence(
        kind=EvidenceKind.KAT,
        engine="harness:wolfssl",
        summary=f"{level}: {outcome}",
        outcome=outcome,
        data={"scheme": scheme.value, "level": level},
    )


def test_endpoint_lists_what_each_peer_got() -> None:
    doc = cbom(tls_run(chrome=PQ, old="X25519"))
    endpoint = component(doc, "protocol:tls:h:443")
    protocol = endpoint["cryptoProperties"]["protocolProperties"]
    assert (protocol["type"], protocol["version"]) == ("tls", "1.3")
    assert [a["ref"] for a in protocol["relatedCryptographicAssets"]] == [
        "algorithm:X25519MLKEM768",
        "algorithm:x25519",
    ]
    assert props(endpoint) == {
        "target": "h:443",
        "floor": "supported",
        "ceiling": "negotiated",
        "complete": "true",
        "peer:chrome": "negotiated, selected X25519MLKEM768",
        "peer:old": "supported, selected X25519",
    }


def test_endpoint_checks_share_the_asset_with_the_negotiation_run() -> None:
    failed = Evidence(
        kind=EvidenceKind.INPUT_VALIDATION,
        engine="e",
        summary="bad",
        outcome=Outcome.FAILED,
        data={"group": "SecP256r1MLKEM768", "ok": True},
    )
    skipped = Evidence(
        kind=EvidenceKind.ERROR, engine="e", summary="s", data={"group": PQ, "ok": False}
    )
    vuln = Vulnerability(
        id="unchecked", title="t", target="h:443", severity=Severity.LOW, evidence=(failed,)
    )
    run = PackRun.from_results("tls", "1", "h:443", [failed, skipped, vuln])
    for runs in ((run, tls_run(a=PQ)), (tls_run(a=PQ), run)):
        doc = cbom(*runs)
        endpoint = component(doc, "protocol:tls:h:443")
        used = endpoint["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
        assert [a["ref"] for a in used] == [
            "algorithm:SecP256r1MLKEM768",
            "algorithm:X25519MLKEM768",
        ]
        got = props(endpoint)
        assert got["check:tls:SecP256r1MLKEM768"] == "failed"
        assert got[f"check:tls:{PQ}"] == "unchecked"
        assert got["floor"] == "negotiated"
        assert doc["vulnerabilities"][0]["affects"] == [{"ref": "protocol:tls:h:443"}]


def test_endpoint_checks_without_a_handshake_are_not_an_asset() -> None:
    ev = Evidence(kind=EvidenceKind.ERROR, engine="e", summary="s", data={"group": PQ, "ok": False})
    doc = cbom(PackRun.from_results("tls", "1", "h:443", [ev]))
    assert doc["components"] == []


def test_hybrid_depends_on_its_parts() -> None:
    doc = cbom(tls_run(a="SecP384r1MLKEM1024"))
    deps = {d["ref"]: d.get("dependsOn") for d in doc["dependencies"]}
    assert deps["algorithm:SecP384r1MLKEM1024"] == ["algorithm:ML-KEM-1024", "algorithm:secp384r1"]
    levels = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel")
        for c in doc["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
    }
    assert levels["SecP384r1MLKEM1024"] == levels["ML-KEM-1024"] == 5
    assert levels["secp384r1"] == 0


def test_classical_server_has_no_pq_asset() -> None:
    doc = cbom(tls_run(capable=False, a="prime256v1"))
    assert [c["bom-ref"] for c in doc["components"]] == [
        "algorithm:secp256r1",
        "protocol:tls:h:443",
    ]


def test_unreached_target_is_not_an_asset() -> None:
    failed = PackRun.failed("tls", "1", "x:443", "boom")
    doc = cbom(tls_run(capable=None, a=None), failed)
    assert doc["components"] == []
    assert props(doc["metadata"]) == {
        "not-covered:tls:h:443": "no handshake completed",
        "not-covered:tls:x:443": "pack failed: boom",
    }


def test_unknown_capability_does_not_claim_a_selection() -> None:
    doc = cbom(tls_run(capable=None, a=PQ, b="X25519"))
    endpoint = props(component(doc, "protocol:tls:h:443"))
    assert endpoint["peer:b"] == "inconclusive"
    assert endpoint["complete"] == "false"


def test_every_known_ssh_and_tls_name_is_mapped() -> None:
    names = [*sorted(tls.PQ_GROUPS), *sorted(PQ_KEX), "X448", "ffdhe2048", "curve25519-sha256"]
    doc = cbom(tls_run(True, **{f"p{i}": n for i, n in enumerate(names)}))
    primitives = {
        c["cryptoProperties"]["algorithmProperties"]["primitive"]
        for c in doc["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
    }
    assert primitives == {"combiner", "kem", "key-agree"}


def test_ssh_sntrup_has_no_nist_category() -> None:
    obs = tls.Observation(
        peer_profile="sntrup-first",
        offered=("sntrup761x25519-sha512@openssh.com",),
        ok=True,
        group="sntrup761x25519-sha512@openssh.com",
        pq_names=PQ_KEX,
    )
    run = PackRun.from_findings("ssh", "1", "h:22", [tls.classify("h:22", obs, True)])
    doc = cbom(run)
    assert component(doc, "protocol:ssh:h:22")["name"] == "SSH 2.0 at h:22"
    for name in ("sntrup761", "sntrup761x25519-sha512"):
        algorithm = component(doc, f"algorithm:{name}")["cryptoProperties"]["algorithmProperties"]
        assert "nistQuantumSecurityLevel" not in algorithm


def test_unknown_group_is_kept_as_unknown() -> None:
    doc = cbom(tls_run(a="brandnew"))
    algorithm = component(doc, "algorithm:brandnew")["cryptoProperties"]["algorithmProperties"]
    assert algorithm == {"primitive": "unknown"}


def test_library_provides_checked_levels_and_carries_the_vulnerability() -> None:
    bad = kem_check(Scheme.MLKEM, 1024, Outcome.FAILED)
    vuln = Vulnerability(
        id="mlkem-wycheproof",
        title="fails",
        target="harness:x",
        severity=Severity.HIGH,
        evidence=(bad,),
        cves=("CVE-2026-10097",),
        references=("https://github.com/C2SP/wycheproof",),
    )
    good = kem_check(Scheme.MLKEM, 768, Outcome.PASSED)
    refused = not_checked("harness:wolfssl", Scheme.MLKEM, 512, "harness refused")
    first = PackRun.from_results("kem", "1", "harness:x", [refused, good, bad, vuln])
    second = PackRun.from_results("kem2", "1", "harness:x", [good])
    doc = cbom(first, second)
    lib = component(doc, "library:harness:x")
    assert (lib["type"], lib["name"]) == ("library", "wolfssl")
    assert props(lib) == {
        "target": "harness:x",
        "check:kem:ML-KEM-512": "unchecked",
        "check:kem:ML-KEM-768": "passed",
        "check:kem:ML-KEM-1024": "failed",
        "check:kem2:ML-KEM-768": "passed",
    }
    provides = {d["ref"]: d.get("provides") for d in doc["dependencies"]}
    assert provides["library:harness:x"] == ["algorithm:ML-KEM-1024", "algorithm:ML-KEM-768"]
    (entry,) = doc["vulnerabilities"]
    assert entry["affects"] == [{"ref": "library:harness:x"}]
    assert entry["ratings"][0]["severity"] == "high"
    assert entry["references"][0]["id"] == "CVE-2026-10097"


def test_signature_library_provides_ml_dsa() -> None:
    check = mldsa.to_evidence(mldsa.SigResult(level=65, verified=210), "harness:liboqs")
    doc = cbom(PackRun.from_results("sig", "1", "sig-harness:x", [check]))
    assert props(component(doc, "library:sig-harness:x"))["check:sig:ML-DSA-65"] == "passed"
    algorithm = component(doc, "algorithm:ML-DSA-65")["cryptoProperties"]["algorithmProperties"]
    assert algorithm == {
        "primitive": "signature",
        "algorithmFamily": "ML-DSA",
        "parameterSetIdentifier": "65",
        "cryptoFunctions": ["keygen", "sign", "verify"],
        "nistQuantumSecurityLevel": 3,
    }


def test_signature_library_provides_slh_dsa() -> None:
    check = slhdsa.to_evidence(slhdsa.SlhResult(level="SHAKE-192s", verified=7), "harness:x")
    doc = cbom(PackRun.from_results("sig", "1", "sig-harness:x", [check]))
    assert props(component(doc, "library:sig-harness:x"))["check:sig:SLH-DSA-SHAKE-192s"] == (
        "passed"
    )
    algorithm = component(doc, "algorithm:SLH-DSA-SHAKE-192s")
    assert algorithm["cryptoProperties"]["algorithmProperties"] == {
        "primitive": "signature",
        "algorithmFamily": "SLH-DSA",
        "parameterSetIdentifier": "SHAKE-192s",
        "cryptoFunctions": ["keygen", "sign", "verify"],
        "nistQuantumSecurityLevel": 3,
    }


def test_kyber_round_3_is_not_listed_as_ml_kem() -> None:
    check = kem_check(Scheme.KYBER_R3, 768, Outcome.PASSED)
    doc = cbom(PackRun.from_results("kem", "1", "harness:x", [check]))
    algorithm = component(doc, "algorithm:Kyber-768")["cryptoProperties"]["algorithmProperties"]
    assert "algorithmFamily" not in algorithm
    assert "nistQuantumSecurityLevel" not in algorithm


def test_check_without_a_parameter_set_is_still_reported() -> None:
    ev = Evidence(kind=EvidenceKind.TIMING, engine="fake", summary="leak", outcome=Outcome.FAILED)
    doc = cbom(PackRun.from_results("kem", "1", "harness:x", [ev]))
    assert props(component(doc, "library:harness:x"))["check:kem:leak"] == "failed"


def test_findings_of_an_unmapped_surface_are_named() -> None:
    run = tls_run(a=PQ).model_copy(update={"pack": "quic"})
    assert props(cbom(run)["metadata"]) == {
        "not-covered:quic:h:443": "results have no CBOM mapping"
    }


def test_document_is_marked_incomplete_and_unique() -> None:
    a, b = cbom(tls_run(a=PQ)), cbom(tls_run(a=PQ))
    assert a["compositions"][0]["aggregate"] == "incomplete"
    assert a["serialNumber"] != b["serialNumber"]


@pytest.mark.parametrize("broken", [{"specVersion": 1.7}, {"components": [{"name": "x"}]}])
def test_the_vendored_schema_rejects_bad_documents(broken: dict[str, Any]) -> None:
    assert not VALIDATOR.is_valid(cbom(tls_run(a=PQ)) | broken)


def x509_run(target: str, **answers: PeerCertificates) -> PackRun:
    pack = TlsX509Pack(lambda: FakeEngine(**answers), lambda: NOW)
    ctx = RunContext(target=target, peer_profiles=tuple(X509_PROFILES))
    return PackRun.from_results("x509", "0.1.0", target, pack.run(ctx))


def test_certificates_join_the_endpoint_they_came_from() -> None:
    doc = cbom(
        x509_run("h:443", rsa=saved("cert_weak"), ml_dsa=saved("cert_mldsa")),
    )
    endpoint = component(doc, "protocol:tls:h:443")
    related = endpoint["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
    assert [a["type"] for a in related] == ["certificate"] * 4
    certs = [component(doc, a["ref"]) for a in related]
    leaf = next(
        c for c in certs if {"name": "pqlatte:key", "value": "ML-DSA-65"} in c["properties"]
    )
    assert leaf["cryptoProperties"]["certificateProperties"]["certificateFormat"] == "X.509"
    pq = component(doc, "algorithm:ML-DSA-65")["cryptoProperties"]["algorithmProperties"]
    assert (pq["algorithmFamily"], pq["nistQuantumSecurityLevel"]) == ("ML-DSA", 3)
    rsa = component(doc, "algorithm:RSA-1024")["cryptoProperties"]["algorithmProperties"]
    assert rsa["nistQuantumSecurityLevel"] == 0
    assert {v["affects"][0]["ref"] for v in doc["vulnerabilities"]} == {"protocol:tls:h:443"}


def test_another_tls_version_is_another_asset() -> None:
    old = replace(saved("cert_mldsa"), version="TLSv1.2")
    doc = cbom(x509_run("h:443", rsa=old))
    assert component(doc, "protocol:tls-1.2:h:443")["name"] == "TLS 1.2 at h:443"


def test_refused_certificates_are_not_covered() -> None:
    doc = cbom(x509_run("h:443"))
    assert doc["components"] == []
    assert doc["metadata"]["properties"][0]["value"] == "no certificate received"


@pytest.mark.parametrize(
    ("family", "properties"),
    [
        ("SLH-DSA-SHAKE-192f", ("SLH-DSA", 3)),
        ("Ed25519", ("EdDSA", 0)),
        ("DSA", (None, 0)),
        ("unknown", (None, None)),
    ],
)
def test_signature_algorithms(family: str, properties: tuple[str | None, int | None]) -> None:
    alg = _signature_algorithm("x", family).properties
    assert (alg.get("algorithmFamily"), alg.get("nistQuantumSecurityLevel")) == properties


def inventory(pack: AttackPack, name: str, target: str) -> PackRun:
    ctx = RunContext(target=target, peer_profiles=pack.default_profiles)
    return PackRun.from_results(name, "1", target, pack.run(ctx))


def test_every_accepted_version_is_an_endpoint_with_its_suites() -> None:
    accepts = {Version.SSL3: ["RC4-SHA"], Version.TLS1_3: ["TLS_AES_128_GCM_SHA256"]}
    server = SuiteServer(accepts)
    doc = cbom(inventory(TlsInventoryPack(lambda: server), "tls", "h:443"), tls_run(a=PQ))
    old = component(doc, "protocol:tls-SSL3.0:h:443")
    assert old["name"] == "SSL 3.0 at h:443"
    (suite,) = old["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    assert suite == {
        "name": "RC4-SHA",
        "algorithms": ["algorithm:RSA key transport", "algorithm:RC4"],
        "identifiers": ["0x00", "0x05"],
    }
    new = component(doc, "protocol:tls:h:443")["cryptoProperties"]["protocolProperties"]
    assert [a["ref"] for a in new["relatedCryptographicAssets"]] == [
        "algorithm:AES-128-GCM",
        "algorithm:X25519MLKEM768",
    ]
    assert [v["affects"] for v in doc["vulnerabilities"]] == [
        [{"ref": "protocol:tls-SSL3.0:h:443"}]
    ] * 2


def test_accepted_groups_belong_to_the_tls13_endpoint() -> None:
    server = SuiteServer({}, groups=("X25519MLKEM768", "secp256r1"))
    doc = cbom(inventory(TlsInventoryPack(lambda: server), "tls", "h:443"))
    endpoint = component(doc, "protocol:tls:h:443")
    protocol = endpoint["cryptoProperties"]["protocolProperties"]
    assert [a["ref"] for a in protocol["relatedCryptographicAssets"]] == [
        "algorithm:X25519MLKEM768",
        "algorithm:secp256r1",
    ]
    assert props(endpoint)["check:tls:tls1.3-groups"] == "passed"


def test_every_tls_group_is_mapped() -> None:
    assert {_ALIASES.get(g, g) for g in GROUPS} <= set(_KNOWN)


def test_every_openssl_cipher_name_is_mapped() -> None:
    names = {s.cipher for s in (*LISTED, *TLS13_SUITES)} - {"None"}
    assert names <= set(_CIPHERS)


def test_ssh_host_keys_are_assets_and_lists_are_properties() -> None:
    server = SshServer(LEGACY, {"ssh-rsa": HostKey("ssh-rsa", 1024)})
    doc = cbom(inventory(SshInventoryPack(lambda: server), "ssh", "h:22"))
    endpoint = component(doc, "protocol:ssh:h:22")
    protocol = endpoint["cryptoProperties"]["protocolProperties"]
    assert [a["ref"] for a in protocol["relatedCryptographicAssets"]] == ["algorithm:RSA-1024"]
    assert props(endpoint)["listed:cipher"] == "3des-cbc,aes128-ctr"
    assert props(endpoint)["check:ssh:kex"] == "failed"
    assert len(doc["vulnerabilities"]) == 4


def test_an_inventory_without_an_answer_is_not_covered() -> None:
    doc = cbom(
        inventory(SshInventoryPack(lambda: SshServer(None)), "ssh", "h:22"),
        inventory(TlsInventoryPack(lambda: SuiteServer({})), "tls", "h:443"),
    )
    assert doc["components"] == []
    assert len(doc["metadata"]["properties"]) == 2
