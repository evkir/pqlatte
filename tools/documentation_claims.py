#!/usr/bin/env python3
"""What the documentation of servers says about TLS, and what their images do.

    sudo env PQLATTE_OPENSSL="$PQLATTE_OPENSSL" "$(command -v python)" \
        tools/documentation_claims.py [IMAGE ...]

Reads the quotes in docs/research/documentation-claims.toml, starts each image with a
certificate and no other TLS setting, runs `pqlatte claims check` against the
container's own address and prints the tables of docs/research/documentation-claims.md
and the digests of the images. With arguments: only those images.

Needs Docker, Linux and root, like tools/server_images.py. Nothing is published on the
host, and the containers are removed again.
"""

import json
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import server_images

CLAIMS = Path(__file__).parents[1] / "docs" / "research" / "documentation-claims.toml"
# What `pqlatte claims check` reads. The other fields of a claim are for this tool:
#   images   the images that the documentation is about
#   url      where the quote is
#   exactly  the server accepts the named groups and no other
#   denied   the documentation says that the check would fail
#   needs    the condition that the documentation names
# A claim without `says` is about documentation that leaves the default open.
FIELDS = ("id", "check", "algorithms", "minimum")
SILENT = "(the documentation does not say)"

Result = tuple[str, str]  # verdict, what was seen


def load(path: Path = CLAIMS) -> list[dict[str, Any]]:
    claims: list[dict[str, Any]] = tomllib.loads(path.read_text(encoding="utf-8"))["claim"]
    return claims


def claims_file(claims: list[dict[str, Any]], target: str) -> str:
    """The claims about one image, as `pqlatte claims check` wants them."""
    text = 'version = 1\nname = "documentation"\n'
    for claim in claims:
        fields = {k: claim[k] for k in FIELDS if k in claim}
        fields |= {"says": claim.get("says", SILENT), "source": claim["url"], "target": target}
        # JSON strings and lists of strings are TOML too.
        text += "[[claim]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in fields.items())
    return text


def result(claim: dict[str, Any], checked: dict[str, Any]) -> Result:
    """The verdict on the documentation, from the verdict on the check."""
    verdict, seen = checked["verdict"], checked["reason"].partition(" (")[0]
    if claim.get("exactly") and verdict == "confirmed":
        (groups,) = (e["data"] for e in checked["evidence"])
        more = [g for g in groups["groups"] if g not in claim["algorithms"]]
        if more:
            verdict, seen = "refuted", f"the server also accepts {', '.join(more)}"
        elif not groups["complete"]:
            verdict, seen = "inconclusive", "the list of groups is not complete"
        else:
            seen += " and no other group"
    if "says" not in claim:
        verdict = {"confirmed": "by default", "refuted": "not by default"}.get(verdict, verdict)
    if claim.get("denied"):
        verdict = {"confirmed": "refuted", "refuted": "confirmed"}.get(verdict, verdict)
    if "needs" in claim and verdict == "refuted":
        verdict = f"refuted, or without {claim['needs']}"
    return verdict, seen


def check(image: str, claims: list[dict[str, Any]], folder: Path) -> tuple[list[Result], str]:
    """One result for each claim, and the digest of the image."""
    setup = server_images.SETUPS[server_images.name(image)]
    try:
        with server_images.started(image, folder) as (address, digest):
            target = f"{address}:{setup.port}"
            if setup.starttls:
                target = f"{setup.starttls}://{target}"
            own, scope, out = (folder / f"{address}-{n}" for n in ("claims", "scope", "json"))
            own.write_text(claims_file(claims, target))
            scope.write_text(
                f'version = 1\nname = "own containers"\nconnections_per_minute = 6000\n'
                f'audit_log = "{address}.jsonl"\n[[target]]\nhost = "{address}"\n'
                f'ports = [{setup.port}]\nallow = ["discovery", "active"]\n'
            )
            argv = [sys.executable, "-m", "pqlatte", "claims", "check", str(own)]
            argv += ["-s", str(scope), "-f", "json", "-o", str(out)]
            done = subprocess.run(argv, capture_output=True, text=True, check=False)  # noqa: S603
            if not out.exists():
                raise RuntimeError(f"claims check ended with {done.returncode}: {done.stderr}")
            report = json.loads(out.read_text())
            out.unlink()  # the next container can get the same address
            pairs = zip(claims, report["results"], strict=True)
            return [result(c, r) for c, r in pairs], digest
    except RuntimeError as exc:
        return [("not tested", str(exc).strip()[-200:])] * len(claims), image


def rows(claims: list[dict[str, Any]], results: dict[tuple[str, str], Result]) -> list[str]:
    """One row for each claim and result, with all images that gave this result."""
    lines = []
    for claim in claims:
        by: dict[Result, list[str]] = {}
        for image in claim["images"]:
            if (claim["id"], image) in results:
                by.setdefault(results[claim["id"], image], []).append(f"`{image}`")
        for (verdict, seen), images in by.items():
            cells = [f"[{claim['of']}]({claim['url']})", ", ".join(images)]
            if "says" in claim:
                cells.insert(1, f"“{claim['says']}”")
            lines.append(f"| {' | '.join(cells)} | **{verdict}**: {seen} |")
    return lines


def main(wanted: list[str]) -> None:
    claims = load()
    about: dict[str, list[dict[str, Any]]] = {}
    for claim in claims:
        for image in claim["images"]:
            if not wanted or image in wanted:
                about.setdefault(image, []).append(claim)
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        server_images.prepare(Path(tmp))
        done = list(pool.map(lambda i: check(i, about[i], Path(tmp)), about))
    results = {
        (claim["id"], image): found
        for image, (found_all, _) in zip(about, done, strict=True)
        for claim, found in zip(about[image], found_all, strict=True)
    }
    print("| Documentation | Says | Images | Result |", "|---|---|---|---|", sep="\n")
    print(*rows([c for c in claims if "says" in c], results), "", sep="\n")
    print("| Documentation | Images | Post-quantum key exchange |", "|---|---|---|", sep="\n")
    print(*rows([c for c in claims if "says" not in c], results), "", sep="\n")
    print(*(digest for _, digest in done), sep="\n")


if __name__ == "__main__":
    main(sys.argv[1:])
