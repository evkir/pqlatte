"""Wycheproof ML-DSA vectors (FIPS 204), run through a signature harness.

The vectors ship in pqlatte/data/wycheproof (see SOURCE there). Two files per
parameter set:

verify  public key, message, context, signature. A valid signature must be
        accepted, an invalid one refused: malformed hints, coefficients of z
        out of range, wrong lengths, a context over 255 bytes.
sign    32-byte seed, message, context. Key generation must give the public
        key and signing must give the exact signature, both of which FIPS 204
        fixes once the randomness is fixed.

Accepting an invalid signature and refusing a valid one are kept apart: the
first is a security failure, the second breaks interoperability.
"""

import json
import lzma
from functools import cache
from importlib import resources
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from pqlatte.engines.harness import HarnessRefused
from pqlatte.engines.sig_harness import HarnessUnsupported
from pqlatte.evidence import Evidence, EvidenceKind, Outcome

SCHEME = "ml-dsa"
LEVELS = (44, 65, 87)
# Accepting these gives a second encoding of a signature the signer made, not
# a signature on something new.
MALLEABILITY_FLAGS = frozenset({"InvalidHintsEncoding"})
_DETERMINISTIC = bytes(32)


class Signer(Protocol):
    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]: ...
    def sign(self, level: int, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes: ...
    def verify(self, level: int, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool: ...


@cache
def groups(level: int, kind: Literal["verify", "sign_seed"]) -> list[dict[str, Any]]:
    if level not in LEVELS:
        raise ValueError(f"unknown level {level} (use 44, 65, 87)")
    ref = resources.files("pqlatte") / "data" / "wycheproof" / f"mldsa_{level}_{kind}_test.json.xz"
    found: list[dict[str, Any]] = json.loads(lzma.decompress(ref.read_bytes()))["testGroups"]
    return found


class SigResult(BaseModel):
    """Test case numbers (tcId) by what went wrong; None: the harness cannot do it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scheme: Literal["ml-dsa"] = "ml-dsa"
    level: int
    verified: int | None = Field(default=None, ge=0)  # vectors run, not passed
    accepted: tuple[int, ...] = ()  # invalid, but the library said valid
    refused: tuple[int, ...] = ()  # valid, but the library said invalid
    only_malleable: bool = False  # every accepted one is a second encoding
    signed: int | None = Field(default=None, ge=0)
    sign_failed: tuple[int, ...] = ()

    @property
    def name(self) -> str:
        return f"ML-DSA-{self.level}"

    @property
    def passed(self) -> bool:
        return not (self.accepted or self.refused or self.sign_failed)


def _verifies(lib: Signer, level: int, pk: bytes, t: dict[str, Any]) -> bool:
    msg, ctx, sig = (bytes.fromhex(t.get(k, "")) for k in ("msg", "ctx", "sig"))
    try:
        return lib.verify(level, pk, msg, ctx, sig)
    except HarnessRefused:
        return False


def _run_verify(lib: Signer, level: int) -> dict[str, Any]:
    total, refused = 0, []
    accepted: dict[int, set[str]] = {}
    try:
        for g in groups(level, "verify"):
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                total += 1
                valid = _verifies(lib, level, pk, t)
                if valid and t["result"] == "invalid":
                    accepted[t["tcId"]] = set(t["flags"])
                elif not valid and t["result"] == "valid":
                    refused.append(t["tcId"])
    except HarnessUnsupported:
        return {}
    return {
        "verified": total,
        "accepted": tuple(accepted),
        "refused": tuple(refused),
        "only_malleable": bool(accepted)
        and all(flags & MALLEABILITY_FLAGS for flags in accepted.values()),
    }


def _signs(lib: Signer, level: int, group: dict[str, Any], t: dict[str, Any]) -> bool:
    msg, ctx = bytes.fromhex(t["msg"]), bytes.fromhex(t.get("ctx", ""))
    rnd = bytes.fromhex(t["rnd"]) if "rnd" in t else _DETERMINISTIC
    try:
        pk, sk = lib.keygen(level, bytes.fromhex(group["privateSeed"]))
        if group.get("publicKey") and pk.hex() != group["publicKey"]:
            return False
        sig = lib.sign(level, sk, msg, ctx, rnd)
    except HarnessRefused:
        return bool(t["result"] == "invalid")
    return bool(t["result"] == "valid" and sig.hex() == t["sig"])


def _run_sign(lib: Signer, level: int) -> dict[str, Any]:
    total, failed = 0, []
    try:
        for g in groups(level, "sign_seed"):
            for t in g["tests"]:
                if "msg" not in t:
                    continue  # only the hash mu is given: an internal interface
                total += 1
                if not _signs(lib, level, g, t):
                    failed.append(t["tcId"])
    except HarnessUnsupported:
        return {}
    return {"signed": total, "sign_failed": tuple(failed)}


def run(lib: Signer, level: int) -> SigResult:
    result = SigResult(level=level, **_run_verify(lib, level), **_run_sign(lib, level))
    if result.verified is None and result.signed is None:
        raise HarnessUnsupported("neither signing nor verification is supported")
    return result


def _ids(ids: tuple[int, ...], limit: int | None = None) -> str:
    text = ",".join(str(i) for i in ids[:limit]) or "-"
    return text if limit is None or len(ids) <= limit else f"{text},..."


def digest(r: SigResult) -> str:
    """One stable line per run, for ground truth."""
    verify = "unchecked" if r.verified is None else str(r.verified)
    sign = "unchecked" if r.signed is None else str(r.signed)
    return (
        f"{'passed' if r.passed else 'failed'} verify={verify} accepted={_ids(r.accepted)}"
        f" refused={_ids(r.refused)} sign={sign} failed={_ids(r.sign_failed)}"
    )


def _count(n: int, what: str) -> str:
    return f"{n} {what}" if n == 1 else f"{n} {what}s"


def _summary(r: SigResult) -> str:
    parts = []
    if r.verified is None:
        parts.append("verification not checked (unsupported by the harness)")
    elif not r.accepted and not r.refused:
        parts.append(f"all {r.verified} verification vectors passed")
    if r.accepted:
        what = ("badly encoded" if r.only_malleable else "invalid") + " signature"
        parts.append(f"{_count(len(r.accepted), what)} accepted (tcId {_ids(r.accepted, 10)})")
    if r.refused:
        parts.append(
            f"{_count(len(r.refused), 'valid signature')} refused (tcId {_ids(r.refused, 10)})"
        )
    if r.signed is None:
        parts.append("signing not checked (unsupported by the harness)")
    elif r.sign_failed:
        ids = _ids(r.sign_failed, 10)
        parts.append(f"{len(r.sign_failed)} of {r.signed} signing vectors failed (tcId {ids})")
    else:
        parts.append(f"all {r.signed} signing vectors passed")
    return f"{r.name}: " + "; ".join(parts)


def to_evidence(result: SigResult, engine: str) -> Evidence:
    return Evidence(
        kind=EvidenceKind.KAT,
        engine=engine,
        summary=_summary(result),
        outcome=Outcome.PASSED if result.passed else Outcome.FAILED,
        data=result.model_dump(mode="json"),
    )
