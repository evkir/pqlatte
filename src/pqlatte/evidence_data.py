"""What the built-in packs put into the ``data`` of their evidence.

The report format leaves ``data`` to the pack. Other programs read it all the same: the
group a client got stands nowhere else. So each built-in pack declares its shapes here,
the published schema is made from them, and the test suite holds every piece of
evidence against them.

A shape of a name and version of a pack stays as it is. New keys come with a new version
of the pack.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic.config import JsonDict

from pqlatte.builtin_packs.kem_rejection import KemImplicitRejectionPack
from pqlatte.builtin_packs.kem_wycheproof import KemWycheproofPack
from pqlatte.builtin_packs.mldsa_wycheproof import MlDsaWycheproofPack
from pqlatte.builtin_packs.slhdsa_checks import SlhDsaChecksPack
from pqlatte.builtin_packs.ssh_client_rejection import SshClientRejectionPack
from pqlatte.builtin_packs.ssh_inventory import SshInventoryPack
from pqlatte.builtin_packs.ssh_negotiation import SshPqKexPack
from pqlatte.builtin_packs.tls_client_rejection import TlsClientRejectionPack
from pqlatte.builtin_packs.tls_inventory import TlsInventoryPack
from pqlatte.builtin_packs.tls_key_share import TlsKeyShareChecksPack
from pqlatte.builtin_packs.tls_negotiation import TlsPqNegotiationPack
from pqlatte.builtin_packs.tls_server_library import TlsServerLibraryPack
from pqlatte.builtin_packs.tls_x509 import TlsX509Pack
from pqlatte.client_fo import ClientScan
from pqlatte.evidence import Outcome
from pqlatte.keyshare import KeyShareScan
from pqlatte.mldsa import SigResult
from pqlatte.packs import AttackPack
from pqlatte.pki import Certificate, Problem
from pqlatte.rejection import RejectionScan
from pqlatte.slhdsa import SlhResult
from pqlatte.tls_suites import Suite
from pqlatte.wycheproof import KatResult

# Marks a key that is left out where it has nothing to say. All others are always there.
OPTIONAL = "x-optional"
_MAYBE: JsonDict = {OPTIONAL: True}


class Shape(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ClientHandshake(Shape):
    """What one client offered and got. The first evidence of a finding."""

    offered: tuple[str, ...] = Field(
        description="TLS groups or SSH key exchanges, in the client's order."
    )
    group: str | None = Field(description="The one that was selected. Null: none.")
    hrr: bool = Field(description="The TLS server asked for another key share first.")
    ok: bool = Field(description="The handshake was completed.")
    key_shares: tuple[str, ...] = Field(
        default=(),
        description="Groups the client sent a key for. TLS only.",
        json_schema_extra=_MAYBE,
    )
    alert: str = Field(
        default="",
        description="The server's fatal alert, if it sent one.",
        json_schema_extra=_MAYBE,
    )


class TlsForcedProbe(Shape):
    """A client that offers nothing but post-quantum groups: can the server do it at all?"""

    offered: tuple[str, ...]
    group: str | None = Field(description="The one that was selected. Null: none.")
    ok: bool = Field(description="The handshake was completed.")
    alert: str | None = Field(description="The server's fatal alert, if it sent one.")


class SshForcedProbe(Shape):
    """A client that offers nothing but post-quantum key exchanges."""

    offered: tuple[str, ...]
    kex: str | None = Field(description="The one that was selected. Null: none.")
    ok: bool = Field(description="The key exchange was completed.")
    server_kex: tuple[str, ...] = Field(description="All that the server lists.")


class NoAnswer(Shape):
    """Nothing to list: refused, or not checked. The kind `error` says not checked."""

    profile: str = Field(description="The peer profile that was tried.")
    ok: bool


class TlsVersion(Shape):
    """One TLS version that the server accepts."""

    profile: str = Field(description="The peer profile, such as tls1.2.")
    ok: Literal[True]
    version: str = Field(description="Such as TLS 1.2.")
    complete: bool = Field(description="False: the list of suites was cut short.")
    offered: int = Field(description="How many suites were offered.")
    suites: tuple[Suite, ...] = Field(description="Those that the server accepts, best first.")
    problems: dict[str, tuple[str, ...]] = Field(description="Weakness to what has it.")
    remarks: tuple[str, ...]


class TlsGroups(Shape):
    """The TLS 1.3 groups that the server accepts."""

    profile: Literal["tls1.3-groups"]
    ok: Literal[True]
    complete: bool = Field(description="False: the list was cut short.")
    offered: tuple[str, ...]
    groups: tuple[str, ...] = Field(description="Those that the server accepts, best first.")


class HeldKey(Shape):
    """A kind of host key that the server lists."""

    name: str = Field(description="Kind and size.")
    held: bool = Field(
        description="The server signed with it. False: not received, or not asked for."
    )
    type: str = Field(default="", description="As SSH calls it.", json_schema_extra=_MAYBE)
    bits: int | None = Field(
        default=None, description="Null: the size follows from the type.", json_schema_extra=_MAYBE
    )


class SshList(Shape):
    """One list of algorithms that the server sends."""

    profile: str = Field(description="Which list: kex, host-key, cipher or mac.")
    ok: Literal[True]
    listed: tuple[str, ...] = Field(description="In the server's order.")
    problems: tuple[str, ...]
    remarks: tuple[str, ...]
    listed_kex: tuple[str, ...] = Field(
        default=(), description="The same list, for kex only.", json_schema_extra=_MAYBE
    )
    host_keys: tuple[HeldKey, ...] = Field(
        default=(), description="For host-key only.", json_schema_extra=_MAYBE
    )


class NoCertificate(Shape):
    """The server sent no certificate to this client."""

    profile: str
    ok: Literal[False]
    alert: str | None = Field(description="The server's fatal alert, if it sent one.")


class Chain(Shape):
    """The certificates that the server sent to this client."""

    profile: str = Field(description="Which kinds of signature the client asked for.")
    ok: Literal[True]
    version: str | None = Field(description="The TLS version of the handshake.")
    signature_scheme: str | None = Field(description="What the server signed the handshake with.")
    chain: tuple[Certificate, ...] = Field(description="The server's own certificate first.")
    problems: tuple[Problem, ...]
    remarks: tuple[str, ...]


class KeyShares(KeyShareScan):
    """Malformed hybrid key shares for one group, and what the server did."""

    ok: Literal[True] = Field(description="A normal handshake worked before the probes.")


class NoKeyShares(Shape):
    """A normal handshake with this group did not work, so it was not tested."""

    group: str
    ok: Literal[False]


class NotTested(Shape):
    """A parameter set that the library does not have, or that could not be tested."""

    scheme: str
    level: int | str = Field(description="The parameter set.")


class ServerLibrary(Shape):
    """The file that the server's process has loaded. Its hash is in artifact_sha256."""

    process: str
    pid: int
    path: str
    built_for: str = Field(
        default="",
        description="The C library it was built for, if it was tested on another.",
        json_schema_extra=_MAYBE,
    )


class Nothing(Shape):
    """The summary says why the library was not tested."""

    # Extra keys are allowed in the published schema, and would make this fit everything.
    model_config = ConfigDict(json_schema_extra={"maxProperties": 0})


_NEGOTIATION = (ClientHandshake, TlsForcedProbe)
SHAPES: dict[type[AttackPack], tuple[type[BaseModel], ...]] = {
    KemImplicitRejectionPack: (RejectionScan, NotTested),
    KemWycheproofPack: (KatResult, NotTested),
    MlDsaWycheproofPack: (SigResult, NotTested),
    SlhDsaChecksPack: (SlhResult, NotTested),
    SshClientRejectionPack: (ClientScan,),
    SshInventoryPack: (SshList, NoAnswer),
    SshPqKexPack: (ClientHandshake, SshForcedProbe),
    TlsClientRejectionPack: (ClientScan,),
    TlsInventoryPack: (TlsVersion, TlsGroups, NoAnswer),
    TlsKeyShareChecksPack: (KeyShares, NoKeyShares),
    TlsPqNegotiationPack: _NEGOTIATION,
    TlsServerLibraryPack: (*_NEGOTIATION, ServerLibrary, KatResult, RejectionScan, Nothing),
    TlsX509Pack: (Chain, NoCertificate, NoAnswer),
}


Measured = RejectionScan | KatResult | SigResult | SlhResult | ClientScan | KeyShareScan


def outcome_of(result: Measured) -> Outcome:
    """What the numbers amount to. A pack that says otherwise contradicts itself."""
    if isinstance(result, ClientScan):
        return result.outcome
    if isinstance(result, KeyShareScan):
        if result.missing_checks:
            return Outcome.FAILED
        return Outcome.PASSED if result.conclusive else Outcome.OBSERVED
    return Outcome.PASSED if result.passed else Outcome.FAILED


def shape_of(pack: type[AttackPack], data: dict[str, Any]) -> type[BaseModel] | None:
    """The declared shape that ``data`` has, with every key it needs and no other."""
    for shape in SHAPES[pack]:
        try:
            shape.model_validate(data)
        except ValidationError:
            continue
        needed = {k for k, f in shape.model_fields.items() if f.json_schema_extra != _MAYBE}
        if needed <= data.keys():
            return shape
    return None
