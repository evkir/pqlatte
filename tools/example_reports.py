"""Make the forged reports in examples/reports from the genuine ones next to them.

    python tools/example_reports.py

The genuine reports are scans of the lab, see examples/README.md. Each forgery is one
change that somebody could make, and expected.json says who has to notice it.
"""

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

FOLDER = Path(__file__).parents[1] / "examples" / "reports"
Raw = dict[str, Any]

GENUINE = {
    "supported": "one of three clients gets no post-quantum key exchange",
    "verified": "the handshake is hybrid, and the server's own library passed its tests",
    "vulnerable": "a library with CVE-2026-10097",
    "claims": "one claim confirmed, one refuted, one that no test can decide",
}


def _client(raw: Raw, name: str) -> Raw:
    found: Raw = next(f for f in raw["runs"][0]["findings"] if f["peer_profile"] == name)
    return found


def _call(raw: Raw, name: str, verdict: str) -> None:
    """Another verdict for one client, and a range that fits it."""
    _client(raw, name)["verdict"] = verdict
    order = ["absent", "supported", "negotiated", "verified"]
    of_all = raw["runs"][0]["verdict"]
    of_all["per_peer"][name] = verdict
    ranks = sorted(order.index(v) for v in of_all["per_peer"].values())
    of_all.update(floor=order[ranks[0]], ceiling=order[ranks[-1]])


def _verified_without_a_test(raw: Raw) -> None:
    _call(raw, "chrome-158", "verified")


def _verified_without_a_handshake(raw: Raw) -> None:
    finding = _client(raw, "chrome-158")
    finding["evidence"] = [e for e in finding["evidence"] if e["kind"] != "selected_group"]


def _verified_with_a_failed_test(raw: Raw) -> None:
    _client(raw, "chrome-158")["evidence"][-1]["outcome"] = "failed"


def _vulnerability_without_a_failure(raw: Raw) -> None:
    for ev in raw["runs"][0]["vulnerabilities"][0]["evidence"]:
        ev["outcome"] = "passed"


def _result_and_error(raw: Raw) -> None:
    raw["runs"][0]["error"] = "timed out"


def _unknown_version(raw: Raw) -> None:
    raw["schema_version"] = "2"


def _unknown_field(raw: Raw) -> None:
    raw["score"] = 100


def _raised_floor(raw: Raw) -> None:
    raw["runs"][0]["verdict"]["floor"] = "negotiated"


def _classical_called_negotiated(raw: Raw) -> None:
    _call(raw, "classical-first", "negotiated")


def _failed_test_called_passed(raw: Raw) -> None:
    raw["runs"][0]["checks"][0]["outcome"] = "passed"
    raw["runs"][0]["vulnerabilities"] = []


def _vulnerability_left_out(raw: Raw) -> None:
    raw["runs"][0]["vulnerabilities"] = []


def _classical_left_out(raw: Raw) -> None:
    raw["classical"] = []


def _refuted_claim_confirmed(raw: Raw) -> None:
    result = next(r for r in raw["results"] if r["verdict"] == "refuted")
    result["verdict"] = "confirmed"


def _made_up_handshake(raw: Raw) -> None:
    _call(raw, "classical-first", "negotiated")
    finding = _client(raw, "classical-first")
    finding["evidence"] = finding["evidence"][:1]
    finding["evidence"][0]["data"]["group"] = "X25519MLKEM768"
    finding["evidence"][0]["summary"] = "selected X25519MLKEM768"
    raw["classical"] = []


SCHEMA, VERDICTS, NOBODY = "schema", "verdicts", "nobody"
FORGED: list[tuple[str, Callable[[Raw], None], str, str]] = [
    ("supported", _verified_without_a_test, SCHEMA, "a client is called verified"),
    ("verified", _verified_without_a_handshake, SCHEMA, "the handshake is taken out"),
    ("verified", _verified_with_a_failed_test, SCHEMA, "a test behind verified has failed"),
    ("vulnerable", _vulnerability_without_a_failure, SCHEMA, "its evidence is called passed"),
    ("supported", _result_and_error, SCHEMA, "a run has a verdict and an error"),
    ("supported", _unknown_version, SCHEMA, "the format version is 2"),
    ("supported", _unknown_field, SCHEMA, "a score is added"),
    ("supported", _raised_floor, VERDICTS, "the range starts at negotiated"),
    ("supported", _classical_called_negotiated, VERDICTS, "a client with X25519 is negotiated"),
    ("vulnerable", _failed_test_called_passed, VERDICTS, "the outcome does not fit the numbers"),
    ("vulnerable", _vulnerability_left_out, VERDICTS, "only the failed test is left"),
    ("supported", _classical_left_out, VERDICTS, "the list of classical cryptography is empty"),
    ("claims", _refuted_claim_confirmed, VERDICTS, "a refuted claim is confirmed"),
    ("supported", _made_up_handshake, NOBODY, "a handshake that did not happen"),
]


def build() -> dict[str, str]:
    """File name to content, for all but the genuine reports."""
    out, cases = {}, []
    for name, what in GENUINE.items():
        cases.append({"file": f"{name}.json", "noticed_by": None, "made_from": None, "about": what})
    for source, change, noticed_by, what in FORGED:
        raw = json.loads((FOLDER / f"{source}.json").read_text("utf-8"))
        before = copy.deepcopy(raw)
        change(raw)
        if raw == before:
            raise ValueError(f"{change.__name__} changes nothing")
        file = f"forged-{change.__name__.strip('_').replace('_', '-')}.json"
        out[file] = json.dumps(raw, indent=2, ensure_ascii=False) + "\n"
        cases.append(
            {"file": file, "noticed_by": noticed_by, "made_from": f"{source}.json", "about": what}
        )
    out["expected.json"] = json.dumps(cases, indent=2) + "\n"
    return out


def main() -> None:
    for name, text in build().items():
        (FOLDER / name).write_text(text, encoding="utf-8")
        print(name)


if __name__ == "__main__":
    main()
