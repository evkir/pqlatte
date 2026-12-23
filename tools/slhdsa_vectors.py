#!/usr/bin/env python3
"""Build src/pqlatte/data/acvp/slhdsa.json.xz from NIST's ACVP-Server files.

    git clone https://github.com/usnistgov/ACVP-Server
    python tools/slhdsa_vectors.py ACVP-Server/gen-val/json-files out.json.xz

The originals are 100 MB, mostly signatures that do not compress. Kept here,
for each of the 12 parameter sets and only for the external, pure interface:

verify  the first vector for each of the seven reasons NIST gives (valid, four
        modified parts, too short, too long)
sign    the two shortest messages with deterministic and the two shortest with
        randomized signing; the expected signature is replaced by its SHA-256
"""

import hashlib
import json
import lzma
import sys
from pathlib import Path
from typing import Any

Json = dict[str, Any]


def _groups(root: Path, mode: str) -> dict[str, list[Json]]:
    doc = json.loads((root / f"SLH-DSA-{mode}-FIPS205" / "internalProjection.json").read_text())
    found: dict[str, list[Json]] = {}
    for g in doc["testGroups"]:
        if (g["signatureInterface"], g["preHash"]) == ("external", "pure"):
            found.setdefault(g["parameterSet"].removeprefix("SLH-DSA-"), []).append(g)
    return found


def _verify(groups: list[Json]) -> list[Json]:
    first: dict[str, Json] = {}
    for t in (t for g in groups for t in g["tests"]):
        first.setdefault(t["reason"], t)
    keys = ("tcId", "testPassed", "reason", "pk", "message", "context", "signature")
    return [{k: t[k] for k in keys} for t in sorted(first.values(), key=lambda t: int(t["tcId"]))]


def _sign(groups: list[Json]) -> list[Json]:
    out = []
    for g in groups:
        for t in sorted(g["tests"], key=lambda t: (len(t["message"]), t["tcId"]))[:2]:
            kept = {k: t[k] for k in ("tcId", "sk", "pk", "message", "context")}
            kept["additionalRandomness"] = t.get("additionalRandomness", "")
            digest = hashlib.sha256(bytes.fromhex(t["signature"])).hexdigest()
            out.append({**kept, "signatureSha256": digest})
    return out


def main(root: Path, out: Path) -> None:
    verify, sign = _groups(root, "sigVer"), _groups(root, "sigGen")
    doc = {
        name: {"verify": _verify(verify[name]), "sign": _sign(sign[name])}
        for name in sorted(verify)
    }
    raw = json.dumps(doc, separators=(",", ":")).encode()
    out.write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
