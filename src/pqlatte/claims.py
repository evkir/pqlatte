"""Claims: what a vendor says about a product, written so that it can be tested.

A claims file is TOML. Each claim quotes the vendor and names the check that
would show it wrong:

    version = 1
    name = "ACME gateway, answers of 2026-12-20"

    [[claim]]
    id = "hybrid-by-default"
    says = "Hybrid post-quantum key exchange is on by default."
    target = "gateway.example.com:443"
    check = "pq-by-default"

A claim without a check stays in the report as not testable, so that nobody
takes its absence for a pass. The file often comes from someone else, so it
cannot name a program to run (``harness:`` targets), and it authorizes nothing:
that is the scope's job.
"""

import hashlib
import re
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from pqlatte import targets, tls
from pqlatte.builtin_packs import ssh_negotiation, tls_negotiation
from pqlatte.scope import explain
from pqlatte.ssh import PQ_KEX
from pqlatte.ssh_algorithms import kex_weakness
from pqlatte.tls_suites import Version

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
CLIENTS = {
    "tls": tuple(tls_negotiation.PROFILES),
    "ssh": tuple(ssh_negotiation.PROFILES),
}


class ClaimsError(ValueError):
    """The claims file is unusable."""


class Check(StrEnum):
    PQ_BY_DEFAULT = "pq-by-default"
    PQ_ONLY = "pq-only"
    ACCEPTS = "accepts"
    MIN_VERSION = "min-version"
    PQ_CERTIFICATE = "pq-certificate"
    LIBRARY_CORRECT = "library-correct"


# The field that only this check reads, and whether it must be there.
_FIELDS = {
    "clients": (Check.PQ_BY_DEFAULT, False),
    "algorithms": (Check.ACCEPTS, True),
    "minimum": (Check.MIN_VERSION, True),
}
_SSH = frozenset({Check.PQ_BY_DEFAULT, Check.PQ_ONLY, Check.ACCEPTS})


def _algorithm(name: str, protocol: str) -> str:
    """The name as the server would show it. A typo must not refute a claim."""
    if protocol == "ssh":
        if name not in PQ_KEX and kex_weakness(name) is None:
            raise ValueError(f"unknown SSH key exchange {name!r}")
        return name
    group = next((g for g in tls.GROUPS if g.lower() == tls.canonical(name).lower()), None)
    if group is None:
        raise ValueError(f"unknown TLS group {name!r} (known: {', '.join(tls.GROUPS)})")
    return group


class Claim(BaseModel):
    """One statement of a vendor, and the check that could show it wrong."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(
        description="Lower-case letters, digits and hyphens.",
        json_schema_extra={"pattern": _SLUG.pattern},
    )
    says: str = Field(min_length=1, description="The vendor's words.")
    source: str | None = Field(
        default=None, description="Where it was said, such as a question number or a page."
    )
    check: Check | None = Field(default=None, description="Null: nothing here can test it.")
    target: str | None = Field(default=None, description="The server that the claim is about.")
    protocol: Literal["tls", "ssh"] = "tls"
    clients: tuple[str, ...] = Field(
        default=(), description="For pq-by-default. Empty: the default offers of real clients."
    )
    algorithms: tuple[str, ...] = Field(default=(), description="For accepts.")
    minimum: Version | None = Field(default=None, description="For min-version.")

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _SLUG.fullmatch(v):
            raise ValueError("id must be a lowercase slug: [a-z0-9-], at most 63 chars")
        return v

    @field_validator("target")
    @classmethod
    def _network_target(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if targets.is_harness(v):
            raise ValueError("a claims file cannot start programs; use pqlatte scan for a library")
        targets.parse_target(v, 1)
        return v

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.check is None:
            extra = [f for f in ("target", *_FIELDS) if getattr(self, f)]
            if extra:
                raise ValueError(f"{', '.join(extra)}: no use without a check")
            return self
        if self.target is None:
            raise ValueError(f"check {self.check.value} needs a target")
        for field, (check, required) in _FIELDS.items():
            given = bool(getattr(self, field))
            if given and check is not self.check:
                raise ValueError(f"{field} is only for {check.value}")
            if required and check is self.check and not given:
                raise ValueError(f"check {check.value} needs {field}")
        if self.protocol == "ssh" and self.check not in _SSH:
            raise ValueError(f"check {self.check.value} is not available for ssh")
        if self.protocol == "ssh" and targets.starttls(self.target):
            raise ValueError(f"{self.target!r} is not an SSH server")
        unknown = [c for c in self.clients if c not in CLIENTS[self.protocol]]
        if unknown:
            known = ", ".join(CLIENTS[self.protocol])
            raise ValueError(f"unknown clients: {', '.join(unknown)} (known: {known})")
        for name in self.algorithms:
            _algorithm(name, self.protocol)
        return self

    @property
    def wanted(self) -> tuple[str, ...]:
        """``algorithms`` under the names that servers and engines use."""
        return tuple(_algorithm(a, self.protocol) for a in self.algorithms)


class SourceDocument(BaseModel):
    """A document that `pqlatte claims draft` read."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    sha256: str


class ClaimFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    draft: bool = False  # nobody has compared the checks with the quotes yet
    document: tuple[SourceDocument, ...] = ()
    name: str = Field(min_length=1)
    claim: tuple[Claim, ...] = Field(min_length=1)

    @field_validator("claim")
    @classmethod
    def _unique(cls, v: tuple[Claim, ...]) -> tuple[Claim, ...]:
        ids = [c.id for c in v]
        twice = sorted({i for i in ids if ids.count(i) > 1})
        if twice:
            raise ValueError(f"ids used twice: {', '.join(twice)}")
        return v


class LoadedClaims(BaseModel):
    """The claims with the hash of the file they came from."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file: ClaimFile
    sha256: str


def load_claims(path: Path) -> LoadedClaims:
    try:
        raw = path.read_bytes()
        file = ClaimFile.model_validate(tomllib.loads(raw.decode("utf-8")))
    except OSError as exc:
        raise ClaimsError(f"cannot read claims file {path}: {exc.strerror}") from None
    except ValidationError as exc:
        raise ClaimsError(f"bad claims file {path}: {explain(exc, 'claims')}") from None
    except ValueError as exc:  # TOML syntax or encoding
        raise ClaimsError(f"bad claims file {path}: {exc}") from None
    if file.draft:
        raise ClaimsError(
            f"{path} is a draft: compare each check with its quote, then remove 'draft = true'"
        )
    return LoadedClaims(file=file, sha256=hashlib.sha256(raw).hexdigest())
