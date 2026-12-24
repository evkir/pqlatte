#!/usr/bin/env python3
"""Turn a PQLatte JSON report into answers for the self-check of the securagen lab.

    python examples/securagen-lab/answers.py report.json > answers.json

The report must name the lab's hosts (kx01.lab.test:443). It needs the packs
tls-inventory and securagen-clients. A report without the second one still
works: then the built-in profiles closest to P1 and P3 answer, marked "derived".

An answer is given only for what a connection showed. What the report does not
say is "unknown", never "no".
"""

import json
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from pqlatte.evidence import Evidence, EvidenceKind
from pqlatte.report import PackRun, Report
from pqlatte.tls import REFUSALS, canonical

# Question of the lab -> group.
HYBRID = {
    "x25519mlkem768_supported": "X25519MLKEM768",
    "secp256r1mlkem768_supported": "SecP256r1MLKEM768",
    "secp384r1mlkem1024_supported": "SecP384r1MLKEM1024",
}
PURE = {"mlkem768_supported": "MLKEM768", "mlkem1024_supported": "MLKEM1024"}
VERSIONS = {"tls12_handshake_succeeds": "tls1.2", "tls13_handshake_succeeds": "tls1.3"}
CLIENTS = "securagen-clients"
# The lab's client -> the closest built-in profile of tls-pq-negotiation.
CLOSEST = {"P1": "chrome-158", "P3": "classical-first"}
# Host names that do not spell the endpoint's id.
IDS = {"kx02t13": "KX-02-t13", "rt03f": "RT-03-fixed"}

Answer = dict[str, str]


def endpoint(target: str) -> str:
    """kx03a.lab.test:443 -> KX-03a."""
    label = target.partition(".")[0]
    return IDS.get(label) or re.sub(r"^[a-z]+", lambda m: m[0].upper() + "-", label)


def yes_no(answer: bool | None) -> str:
    return "unknown" if answer is None else "yes" if answer else "no"


def either(answers: Iterable[bool | None]) -> bool | None:
    """A yes is enough; a no needs every part to be no."""
    known = list(answers)
    return True if True in known else None if None in known else False


def names(ev: Evidence, key: str) -> list[str]:
    value = ev.data.get(key)
    return [str(v) for v in value] if isinstance(value, list) else []


def group_answer(group: str, evidence: Iterable[Evidence]) -> bool | None:
    """Whether the server took ``group``, from every connection of the report."""
    answers = set()
    for ev in evidence:
        data = ev.data
        if data.get("profile") == "tls1.3-groups":
            if group in names(ev, "groups"):
                answers.add(True)
            elif data.get("complete") or (not data["ok"] and ev.kind is EvidenceKind.INVENTORY):
                answers.add(False)
        elif group in names(ev, "offered"):
            if data["ok"] and canonical(str(data["group"])) == group:
                answers.add(True)
            elif not data["ok"] and data.get("alert") in REFUSALS:
                answers.add(False)
    if len(answers) > 1:
        raise ValueError(f"the report contradicts itself about {group}")
    return answers.pop() if answers else None


def version_answer(profile: str, checks: Iterable[Evidence]) -> bool | None:
    for ev in checks:
        if ev.data.get("profile") == profile:
            return True if ev.data["ok"] else False if ev.kind is EvidenceKind.INVENTORY else None
    return None


def client(name: str, runs: Iterable[PackRun]) -> tuple[Evidence | None, dict[str, str]]:
    """The one handshake of a client, and what marks it if it is only a similar client."""
    peers = {(r.pack, f.peer_profile): f for r in runs for f in r.findings}
    exact = peers.get((CLIENTS, name))
    found = exact or peers.get(("tls-pq-negotiation", CLOSEST[name]))
    mark = {} if exact else {"kind": "derived"}
    # The first evidence is the client's own handshake.
    return (found.evidence[0] if found and found.evidence else None), mark


def client_answers(runs: list[PackRun], hybrid: bool | None) -> Iterator[tuple[str, Answer]]:
    p1, mark = client("P1", runs)
    outcome = forced = "unknown"
    if p1 is not None and p1.data["ok"]:
        classical = p1.data["group"] not in HYBRID.values()
        outcome = "classical" if classical else "hybrid"
        forced = yes_no(classical and bool(p1.data["hrr"]))
    elif p1 is not None and p1.data.get("alert") in REFUSALS:
        outcome, forced = "fail", "not_applicable"
    yield "browser_like_outcome", {"answer": outcome} | mark
    yield "classical_forced_by_hrr", {"answer": forced} | mark

    p3, mark = client("P3", runs)
    retry = "unknown"
    if hybrid is False or (p3 is not None and p3.data.get("alert") in REFUSALS):
        retry = "not_applicable"
    elif p3 is not None and p3.data["ok"]:
        if p3.data["hrr"] and p3.data["group"] == "X25519MLKEM768":
            retry = "retries_to_hybrid"
        elif not p3.data["hrr"] and p3.data["group"] == "X25519":
            retry = "accepts_classical_share"
    yield "retry_behaviour", {"answer": retry} | mark


def answers(runs: list[PackRun]) -> dict[str, Answer]:
    """Question -> answer for one endpoint."""
    checks = [c for r in runs if r.pack == "tls-inventory" for c in r.checks]
    evidence = [*checks, *(e for r in runs for f in r.findings for e in f.evidence)]
    groups = {q: group_answer(g, evidence) for q, g in (HYBRID | PURE).items()}
    direct = groups | {
        "any_hybrid_supported": either(groups[q] for q in HYBRID),
        "any_pq_pure_supported": either(groups[q] for q in PURE),
        **{q: version_answer(p, checks) for q, p in VERSIONS.items()},
    }
    out = {q: {"answer": yes_no(a)} for q, a in direct.items()}
    return out | dict(client_answers(runs, groups["x25519mlkem768_supported"]))


def document(report: Report, invocation: str) -> dict[str, Any]:
    targets = dict.fromkeys(r.target for r in report.runs)
    return {
        "tool": {
            "name": report.tool,
            "version": report.tool_version,
            "invocation": invocation,
        },
        "answers": [
            {"endpoint": endpoint(t), "question": q} | a
            for t in targets
            for q, a in answers([r for r in report.runs if r.target == t]).items()
        ],
    }


def main() -> None:
    report = Report.model_validate_json(Path(sys.argv[1]).read_bytes())
    packs = " ".join(f"-p {p}" for p in dict.fromkeys(r.pack for r in report.runs))
    json.dump(document(report, f"pqlatte scan HOST:443 {packs} -f json"), sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
