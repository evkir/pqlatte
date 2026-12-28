"""SLH-DSA (FIPS 205) checks, run through a signature harness.

Vectors, from NIST's ACVP server (see SOURCE in pqlatte/data/acvp):

verify  one valid signature must be accepted; six invalid ones refused: a
        changed message, R, FORS part or hypertree part, one byte too few,
        one too many
sign    key generation must give the public key and signing the exact
        signature, for deterministic and for randomized signing

Tampering: an SLH-DSA signature is a list of n-byte hash values, and FIPS 205
binds every one of them. So one bit is flipped in each value of a valid
signature in turn, and every such signature must be refused. NIST changes one
place per vector; a verifier that skips a tree or a layer can pass those.
"""

import hashlib
import json
import lzma
from functools import cache
from importlib import resources
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from pqlatte.engines.harness import HarnessRefused
from pqlatte.engines.sig_harness import HarnessUnsupported, SigLibrary, accepts
from pqlatte.evidence import Evidence, EvidenceKind, Outcome
from pqlatte.mldsa import count, listing

SCHEME = "slh-dsa"
# Every parameter set and n, the size in bytes of one hash value.
SETS: dict[str, int] = {
    f"{family}-{bits}{speed}": bits // 8
    for family in ("SHA2", "SHAKE")
    for bits in (128, 192, 256)
    for speed in "sf"
}
_TRAILING = "invalid signature - too large"


@cache
def _document() -> dict[str, Any]:
    ref = resources.files("pqlatte") / "data" / "acvp" / "slhdsa.json.xz"
    doc: dict[str, Any] = json.loads(lzma.decompress(ref.read_bytes()))
    return doc


def vectors(name: str, kind: Literal["verify", "sign"]) -> list[dict[str, Any]]:
    if name not in SETS:
        raise ValueError(f"unknown parameter set {name!r} (use {', '.join(SETS)})")
    found: list[dict[str, Any]] = _document()[name][kind]
    return found


class SlhResult(BaseModel):
    """ACVP vectors of one SLH-DSA parameter set, and changed signatures."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scheme: Literal["slh-dsa"] = "slh-dsa"
    level: str
    verified: int | None = Field(
        default=None, ge=0, description="Verification vectors run, not passed. Null: not supported."
    )
    accepted: tuple[int, ...] = Field(
        default=(), description="tcId of invalid signatures that the library took."
    )
    refused: tuple[int, ...] = Field(
        default=(), description="tcId of valid signatures that the library refused."
    )
    only_trailing: bool = Field(default=False, description="The one taken has bytes after its end.")
    tampered: int | None = Field(
        default=None, ge=0, description="Hash values of a signature that were changed in turn."
    )
    unbound: tuple[int, ...] = Field(
        default=(), description="Numbers of the hash values whose change was not noticed."
    )
    signed: int | None = Field(
        default=None, ge=0, description="Signing vectors run, not passed. Null: not supported."
    )
    sign_failed: tuple[int, ...] = Field(
        default=(), description="tcId of signing vectors with a wrong result."
    )

    @property
    def name(self) -> str:
        return f"SLH-DSA-{self.level}"

    @property
    def passed(self) -> bool:
        return not (self.accepted or self.refused or self.unbound or self.sign_failed)

    @property
    def forgeable(self) -> bool:
        return bool(self.unbound or (self.accepted and not self.only_trailing))


def _run_verify(lib: SigLibrary, name: str) -> dict[str, Any]:
    tests = vectors(name, "verify")
    accepted, refused = {}, []
    try:
        for t in tests:
            args = (bytes.fromhex(t[k]) for k in ("pk", "message", "context", "signature"))
            valid = accepts(lib, name, *args)
            if valid and not t["testPassed"]:
                accepted[t["tcId"]] = t["reason"]
            elif not valid and t["testPassed"]:
                refused.append(t["tcId"])
    except HarnessUnsupported:
        return {}
    found = {
        "verified": len(tests),
        "accepted": tuple(accepted),
        "refused": tuple(refused),
        "only_trailing": set(accepted.values()) == {_TRAILING},
    }
    # Without an accepted signature to start from, refusals prove nothing.
    return found if refused else {**found, **_tamper(lib, name)}


def _tamper(lib: SigLibrary, name: str) -> dict[str, Any]:
    (t,) = (t for t in vectors(name, "verify") if t["testPassed"])
    pk, msg, ctx, sig = (bytes.fromhex(t[k]) for k in ("pk", "message", "context", "signature"))
    n = SETS[name]
    unbound = []
    for i in range(len(sig) // n):
        bad = bytearray(sig)
        bad[i * n + i % n] ^= 1 << i % 8  # another byte and bit each time
        if accepts(lib, name, pk, msg, ctx, bytes(bad)):
            unbound.append(i)
    return {"tampered": len(sig) // n, "unbound": tuple(unbound)}


def _signs(lib: SigLibrary, name: str, t: dict[str, Any]) -> bool:
    """FIPS 205 keys are SK.seed, SK.prf, PK.seed, PK.root: the first three make it."""
    args = (bytes.fromhex(t[k]) for k in ("message", "context", "additionalRandomness"))
    try:
        pk, sk = lib.keygen(name, bytes.fromhex(t["sk"])[: 3 * SETS[name]])
        if pk.hex().upper() != t["pk"].upper():
            return False
        sig = lib.sign(name, sk, *args)
    except HarnessRefused:
        return False
    return bool(hashlib.sha256(sig).hexdigest() == t["signatureSha256"])


def _run_sign(lib: SigLibrary, name: str) -> dict[str, Any]:
    tests = vectors(name, "sign")
    try:
        failed = tuple(t["tcId"] for t in tests if not _signs(lib, name, t))
    except HarnessUnsupported:
        return {}
    return {"signed": len(tests), "sign_failed": failed}


def run(lib: SigLibrary, name: str) -> SlhResult:
    result = SlhResult(level=name, **_run_verify(lib, name), **_run_sign(lib, name))
    if result.verified is None and result.signed is None:
        raise HarnessUnsupported("neither signing nor verification is supported")
    return result


def digest(r: SlhResult) -> str:
    """One stable line per run, for ground truth."""
    verify, tampered, sign = (
        "unchecked" if n is None else str(n) for n in (r.verified, r.tampered, r.signed)
    )
    return (
        f"{'passed' if r.passed else 'failed'} verify={verify} accepted={listing(r.accepted)}"
        f" refused={listing(r.refused)} tampered={tampered} unbound={listing(r.unbound)}"
        f" sign={sign} failed={listing(r.sign_failed)}"
    )


def _summary(r: SlhResult) -> str:
    parts = []
    if r.verified is None:
        parts.append("verification not checked (unsupported by the harness)")
    elif not r.accepted and not r.refused:
        parts.append(f"all {r.verified} verification vectors passed")
    if r.accepted:
        what = "signature with trailing bytes" if r.only_trailing else "invalid signature"
        parts.append(f"{count(len(r.accepted), what)} accepted (tcId {listing(r.accepted, 10)})")
    if r.refused:
        ids = listing(r.refused, 10)
        parts.append(f"{count(len(r.refused), 'valid signature')} refused (tcId {ids})")
    if r.unbound:
        parts.append(
            f"{len(r.unbound)} of {r.tampered} hash values can be changed unnoticed"
            f" (number {listing(r.unbound, 10)})"
        )
    elif r.tampered is not None:
        parts.append(f"a change in any of {r.tampered} hash values is refused")
    if r.signed is None:
        parts.append("signing not checked (unsupported by the harness)")
    elif r.sign_failed:
        ids = listing(r.sign_failed, 10)
        parts.append(f"{len(r.sign_failed)} of {r.signed} signing vectors failed (tcId {ids})")
    else:
        parts.append(f"all {r.signed} signing vectors passed")
    return f"{r.name}: " + "; ".join(parts)


def to_evidence(result: SlhResult, engine: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.KAT,
        engine=engine,
        summary=_summary(result),
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )
