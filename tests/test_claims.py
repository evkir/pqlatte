import hashlib
from pathlib import Path
from typing import Any

import pytest

from pqlatte.claims import Check, Claim, ClaimsError, load_claims
from pqlatte.tls_suites import Version

HEAD = 'version = 1\nname = "ACME"\n'


def claim(**fields: Any) -> Claim:
    base = {"id": "c", "says": "s", "target": "h", "check": "pq-by-default"}
    return Claim.model_validate({k: v for k, v in (base | fields).items() if v is not None})


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "claims.toml"
    path.write_text(text)
    return path


def test_a_file_is_loaded_with_its_hash(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        HEAD
        + """
[[claim]]
id = "floor"
says = "TLS 1.3 only."
source = "question 13"
target = "gw.example.com:8443"
check = "min-version"
minimum = "tls1.3"

[[claim]]
id = "training"
says = "Our staff is trained."
""",
    )
    loaded = load_claims(path)
    floor, training = loaded.file.claim
    assert (floor.check, floor.minimum) == (Check.MIN_VERSION, Version.TLS1_3)
    assert training.check is None
    assert loaded.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("given", "want"),
    [
        ("secp384r1mlkem1024", "SecP384r1MLKEM1024"),
        ("prime256v1", "secp256r1"),
        ("X25519", "X25519"),
    ],
)
def test_groups_are_found_by_any_spelling(given: str, want: str) -> None:
    assert claim(check="accepts", algorithms=[given]).wanted == (want,)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"target": None}, "needs a target"),
        ({"target": "harness:rm -rf x"}, "cannot start programs"),
        ({"target": "sig-harness:x"}, "cannot start programs"),
        ({"target": "-connect"}, "bad target"),
        ({"check": None}, "target: no use without a check"),
        ({"check": "accepts"}, "needs algorithms"),
        ({"check": "min-version"}, "needs minimum"),
        ({"check": "min-version", "minimum": "tls1.4"}, "minimum"),
        ({"check": "quantum-safe"}, "check"),
        ({"minimum": "tls1.3"}, "minimum is only for min-version"),
        ({"check": "accepts", "algorithms": ["MLKEM786"]}, "unknown TLS group"),
        ({"check": "accepts", "protocol": "ssh", "algorithms": ["mlkm"]}, "unknown SSH key"),
        ({"check": "pq-certificate", "protocol": "ssh"}, "not available for ssh"),
        ({"target": "smtp://h", "protocol": "ssh"}, "'smtp://h' is not an SSH server"),
        ({"target": "gopher://h"}, "unknown protocol"),
        ({"clients": ["netscape"]}, "unknown clients: netscape"),
        ({"clients": ["chrome-158"], "protocol": "ssh"}, "unknown clients: chrome-158"),
        ({"id": "A b"}, "lowercase slug"),
        ({"says": ""}, "says"),
        ({"score": 5}, "score"),
    ],
)
def test_a_claim_that_cannot_be_judged_is_refused(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        claim(**fields)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("version = 1\n", "name"),
        (HEAD, "claim"),
        (HEAD + "claim = []\n", "claim"),
        (HEAD + '[[claim]]\nid = "a"\nsays = "x"\n' * 2, "ids used twice: a"),
        ("version = \n", "bad claims file"),
        (HEAD.replace("1", "2"), "version"),
    ],
)
def test_a_bad_file_says_what_is_wrong(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ClaimsError, match=message):
        load_claims(write(tmp_path, text))


def test_a_missing_file_is_named(tmp_path: Path) -> None:
    with pytest.raises(ClaimsError, match=r"cannot read claims file .*nothing\.toml"):
        load_claims(tmp_path / "nothing.toml")


def test_a_draft_is_refused_until_it_is_reviewed(tmp_path: Path) -> None:
    path = tmp_path / "claims.toml"
    body = 'version = 1\nname = "n"\n[[document]]\nname = "a.pdf"\nsha256 = "00"\n'
    claim = '[[claim]]\nid = "a"\nsays = "x"\n'
    path.write_text("draft = true\n" + body + claim)
    with pytest.raises(ClaimsError, match="is a draft: compare each check with its quote"):
        load_claims(path)
    path.write_text(body + claim)
    assert load_claims(path).file.document[0].name == "a.pdf"
