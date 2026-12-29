"""Attack pack plugin API.

A pack is a class that subclasses ``AttackPack`` and is exposed through the
``pqlatte.packs`` entry-point group, so third parties ship packs as normal
Python distributions:

    [project.entry-points."pqlatte.packs"]
    fo-tail = "my_pkg.fo_tail:FoTailPack"
"""

import inspect
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from importlib.metadata import EntryPoint, entry_points
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from pqlatte import targets
from pqlatte.engines import NetworkEngine
from pqlatte.evidence import Evidence, Finding
from pqlatte.limits import RateLimiter
from pqlatte.scope import Activity
from pqlatte.vuln import Vulnerability

# What a pack may yield: findings (negotiation verdicts), implementation
# checks (PASSED/FAILED evidence) and the vulnerabilities failures prove.
Result = Finding | Evidence | Vulnerability

ENTRY_POINT_GROUP = "pqlatte.packs"
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class Surface(StrEnum):
    TLS = "tls"
    SSH = "ssh"
    KEM = "kem"
    SIGNATURE = "signature"
    TLS_CLIENT = "tls-client"
    SSH_CLIENT = "ssh-client"
    WEB3 = "web3"  # reserved for v0.2


# Surfaces tested through a local harness rather than over the network, and
# the target prefix that names such a harness.
LIBRARY_SURFACES = {
    Surface.KEM: targets.KEM_PREFIX,
    Surface.SIGNATURE: targets.SIGNATURE_PREFIX,
}

# Surfaces whose target is an endpoint we listen on, so the peer under test is
# whoever connects. The scope still has to allow the address we bind.
LISTENING_SURFACES = {
    Surface.TLS_CLIENT: targets.CLIENT_PREFIX,
    Surface.SSH_CLIENT: targets.CLIENT_PREFIX,
}

_PREFIXED = LIBRARY_SURFACES | LISTENING_SURFACES


class PackInfo(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    version: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    surfaces: frozenset[Surface] = Field(min_length=1)
    references: tuple[str, ...] = ()

    @field_validator("name")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not _SLUG.fullmatch(v):
            raise ValueError("name must be a lowercase slug: [a-z0-9-], 2-63 chars")
        return v


class RunContext(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    target: str = Field(min_length=1)
    peer_profiles: tuple[str, ...] = Field(min_length=1)
    timeout_s: float = Field(default=10.0, gt=0)
    limiter: RateLimiter | None = None
    # Of the target, if the scope check depended on them.
    addresses: tuple[str, ...] = ()

    def engine[E: NetworkEngine](self, factory: Callable[[], E]) -> E:
        """Start an engine that connects only to addresses the scope check has seen,
        and in the way the target asks for.
        """
        engine = factory()
        engine.addresses = self.addresses
        engine.starttls = targets.starttls(self.target)
        return engine

    def before_connection(self) -> None:
        """Call before every connection to the target: waits for the scope's rate limit."""
        if self.limiter is not None:
            self.limiter.acquire()


class AttackPack(ABC):
    info: ClassVar[PackInfo]
    # Peer profiles run when the caller does not pick any.
    default_profiles: ClassVar[tuple[str, ...]] = ("default",)
    # Opt-in packs run only when named with --pack: they send malformed input
    # or need a tool most installs do not have.
    opt_in: ClassVar[bool] = False
    # What a network pack does to its target. A pack that does not say is
    # treated as active, so it needs the stronger permission.
    activity: ClassVar[Activity] = Activity.ACTIVE
    # Port used when a network target names none; None makes the port mandatory.
    default_port: ClassVar[int | None] = None

    # Whether targets such as smtp://host work. Only for packs whose engine heeds
    # NetworkEngine.starttls: any other would talk TLS to a server that waits for text.
    starttls: ClassVar[bool] = False

    @classmethod
    def accepts(cls, target: str) -> bool:
        """Each surface takes the targets that name it: a harness, an endpoint to
        listen on, or a server to reach.
        """
        prefixes = tuple(p for s, p in _PREFIXED.items() if s in cls.info.surfaces)
        if prefixes:
            return target.startswith(prefixes)
        if targets.is_harness(target) or targets.is_client(target):
            return False
        return cls.starttls or targets.starttls(target) is None

    @classmethod
    def activity_on(cls, target: str) -> Activity:
        """What the pack does to this target: some servers take offence at any scan."""
        return Activity.ACTIVE if targets.starttls(target) in targets.DISTURBED else cls.activity

    @abstractmethod
    def run(self, ctx: RunContext) -> Iterable[Result]:
        """Run the pack against ``ctx.target`` and yield its results."""


@dataclass
class Registry:
    packs: dict[str, type[AttackPack]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


def _not_creatable(cls: type[AttackPack]) -> str | None:
    """Why a scan, which calls the class without arguments, could not create the pack."""
    if missing := sorted(cls.__abstractmethods__):
        return f"does not define {', '.join(missing)}"
    try:
        inspect.signature(cls).bind()
    except TypeError as exc:
        return f"the constructor has to work without arguments: {exc}"
    return None


def load_packs(eps: Iterable[EntryPoint] | None = None) -> Registry:
    """Discover packs. A broken third-party pack is recorded, not raised."""
    reg = Registry()
    for ep in entry_points(group=ENTRY_POINT_GROUP) if eps is None else eps:
        try:
            obj = ep.load()
        except Exception as exc:  # noqa: BLE001 - plugin isolation
            reg.errors[ep.name] = f"import failed: {exc!r}"
            continue
        if not (isinstance(obj, type) and issubclass(obj, AttackPack)):
            reg.errors[ep.name] = "not an AttackPack subclass"
            continue
        info = getattr(obj, "info", None)
        if not isinstance(info, PackInfo):
            reg.errors[ep.name] = "missing or invalid `info: PackInfo`"
            continue
        if info.name != ep.name:
            reg.errors[ep.name] = f"entry point name != info.name ({info.name!r})"
            continue
        if why := _not_creatable(obj):
            reg.errors[ep.name] = why
            continue
        if info.name in reg.packs:
            reg.errors[ep.name] = "duplicate pack name"
            continue
        reg.packs[info.name] = obj
    return reg
