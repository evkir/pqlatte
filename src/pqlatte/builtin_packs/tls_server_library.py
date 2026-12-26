"""TLS server library: is the ML-KEM a server negotiates also computed right?

Joins two facts that are separate everywhere else. The handshakes show which
client gets ML-KEM. The process at the other end of a connection shows which
libcrypto file it has loaded, and a copy of that file is tested:

encapsulation   what a TLS server does with a client's key, malformed keys
                included (Wycheproof)
decapsulation   the other side of the exchange (Wycheproof), which this file
                does when a program uses it as a client
rejection       one flipped bit at every ciphertext byte must give exactly the
                rejection key of FIPS 203

A client that got ML-KEM is ``verified`` if all three passed for its parameter
set. Otherwise it stays ``negotiated``, with the reason.

Runs on the server itself, Linux only, for programs that load OpenSSL as a
shared library.
"""

import re
from collections.abc import Callable, Iterator
from typing import ClassVar, Protocol

from pydantic import JsonValue

from pqlatte import rejection, server_process, targets, wycheproof
from pqlatte.builtin_packs.tls_negotiation import (
    DEFAULT_PORT,
    PROFILES,
    NegotiationEngine,
    TlsPqNegotiationPack,
)
from pqlatte.engines.harness import HarnessError
from pqlatte.engines.openssl import OpenSSLEngine
from pqlatte.engines.server_library import open_library
from pqlatte.evidence import Evidence, EvidenceKind, Finding, Outcome
from pqlatte.fo import Scheme
from pqlatte.packs import AttackPack, PackInfo, Result, RunContext, Surface
from pqlatte.scope import Activity
from pqlatte.server_process import LibraryUnknown, Server
from pqlatte.verdict import Verdict
from pqlatte.vuln import Severity, Vulnerability

ENGINE = "process-map"
_LEVEL = re.compile(r"MLKEM(512|768|1024)$")


class Finder(Protocol):
    def __call__(
        self, where: tuple[str, ...], port: int, timeout_s: float, starttls: str | None
    ) -> Server: ...


def level_of(finding: Finding) -> int | None:
    """The ML-KEM parameter set this client negotiated."""
    if finding.verdict is not Verdict.NEGOTIATED:
        return None
    groups = (e.data.get("group") for e in finding.evidence if e.data.get("ok"))
    found = [m for g in groups if (m := _LEVEL.search(str(g)))]
    return int(found[0][1]) if found else None


def check_library(server: Server, levels: list[int], timeout_s: float) -> list[Evidence]:
    """The file, then three checks per parameter set. All carry the file's SHA-256."""
    with open_library(server, timeout_s) as (harness, sha256, foreign_libc):
        engine = f"harness:{harness.hello().impl}"
        path = server.libcrypto.path
        data: dict[str, JsonValue] = {"process": server.name, "pid": server.pid, "path": path}
        runs = f"{server.name} (pid {server.pid}) runs {path}"
        if foreign_libc is not None:
            # The file is the server's, but the C library under it is not.
            data["built_for"] = foreign_libc
            runs += f" (built for {foreign_libc}, tested on this machine's C library)"
        out = [
            Evidence(
                kind=EvidenceKind.LIBRARY,
                engine=ENGINE,
                summary=f"{runs}, {engine[8:]}",
                data=data,
            )
        ]
        for level in levels:
            out += [
                wycheproof.to_evidence(wycheproof.run_encaps(harness, level), engine),
                wycheproof.to_evidence(wycheproof.run(harness, level), engine),
                rejection.to_evidence(rejection.scan(harness, Scheme.MLKEM, level), engine),
            ]
        return [e.model_copy(update={"artifact_sha256": sha256}) for e in out]


def digests(checks: tuple[Evidence, ...]) -> dict[str, str]:
    """Parameter set and check -> one stable line, for ground truth."""
    out = {}
    for ev in checks:
        if ev.kind is EvidenceKind.KAT:
            kat = wycheproof.KatResult.model_validate(ev.data)
            out[f"{kat.level} {kat.operation}"] = wycheproof.digest(kat)
        elif ev.kind is EvidenceKind.REJECTION:
            scan = rejection.RejectionScan.model_validate(ev.data)
            out[f"{scan.level} rejection"] = rejection.digest(scan)
    return out


def _only_unchecked_keys(ev: Evidence) -> bool:
    """All that failed is that malformed encapsulation keys were not refused."""
    if ev.data.get("operation") != "encapsulation":
        return False
    result = wycheproof.KatResult.model_validate(ev.data)
    tests = {t["tcId"]: t["result"] for t in wycheproof.encaps_vectors(result.level)}
    return all(tests.get(i) == "invalid" for i in result.failed)


class TlsServerLibraryPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="tls-server-library",
        version="0.2.0",
        summary="TLS 1.3 on this machine: test the ML-KEM of the very libcrypto the server runs",
        surfaces=frozenset({Surface.TLS}),
        references=(
            "https://csrc.nist.gov/pubs/fips/203/final",
            "https://github.com/C2SP/wycheproof",
        ),
    )
    default_profiles: ClassVar[tuple[str, ...]] = tuple(PROFILES)
    opt_in: ClassVar[bool] = True  # works only on the server itself
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = DEFAULT_PORT
    starttls: ClassVar[bool] = True

    def __init__(
        self,
        engine_factory: Callable[[], NegotiationEngine] = OpenSSLEngine,
        find: Finder = server_process.find,
        check: Callable[[Server, list[int], float], list[Evidence]] = check_library,
    ) -> None:
        self._negotiation = TlsPqNegotiationPack(engine_factory)
        self._find = find
        self._check = check

    def _locate(self, ctx: RunContext) -> Server:
        host, port = targets.parse_target(ctx.target, DEFAULT_PORT)
        ctx.before_connection()
        where = ctx.addresses or (host,)
        return self._find(where, port, ctx.timeout_s, targets.starttls(ctx.target))

    def _examine(
        self, ctx: RunContext, before: Server, findings: list[Finding]
    ) -> tuple[list[Evidence], str | None]:
        """The checks of the library, and why they do not count for the handshakes, if so."""
        levels = sorted({x for f in findings if (x := level_of(f))})
        if not levels:
            return [], "no client negotiated ML-KEM"
        try:
            checks = self._check(before, levels, ctx.timeout_s)
            after = self._locate(ctx)
        except (LibraryUnknown, HarnessError) as exc:
            return [], str(exc)
        if (after.libcrypto, after.libssl) != (before.libcrypto, before.libssl):
            return checks, "the server changed its library during the test"
        return checks, None

    def run(self, ctx: RunContext) -> Iterator[Result]:
        # The process before and after the handshakes, so that they fall in between.
        problem: str | None
        checks: list[Evidence] = []
        try:
            before = self._locate(ctx)
        except LibraryUnknown as exc:
            findings, problem = list(self._negotiation.run(ctx)), str(exc)
        else:
            findings = list(self._negotiation.run(ctx))
            checks, problem = self._examine(ctx, before, findings)

        yield from (self._judge(f, checks, problem) for f in findings)
        yield from checks
        if problem is not None:
            yield Evidence(
                kind=EvidenceKind.ERROR,
                engine=ENGINE,
                summary=f"server library: not checked, {problem}",
            )
        failed = [e for e in checks if e.outcome is Outcome.FAILED]
        if failed:
            yield self._vulnerability(ctx.target, failed)

    @staticmethod
    def _judge(finding: Finding, checks: list[Evidence], problem: str | None) -> Finding:
        level = level_of(finding)
        if level is None:
            return finding
        if problem is not None:
            return finding.model_copy(update={"reason": f"library not checked: {problem}"})
        own = [e for e in checks if e.data.get("level") == level]
        if any(e.outcome is not Outcome.PASSED for e in own):
            return finding.model_copy(update={"reason": f"the server's ML-KEM-{level} is wrong"})
        about = [e for e in checks if e.kind is EvidenceKind.LIBRARY]
        # Built anew, not copied: the model checks what ``verified`` needs.
        return Finding(
            target=finding.target,
            peer_profile=finding.peer_profile,
            verdict=Verdict.VERIFIED,
            evidence=(*finding.evidence, *about, *own),
        )

    def _vulnerability(self, target: str, failed: list[Evidence]) -> Vulnerability:
        names = ", ".join(dict.fromkeys(e.summary.split(":", 1)[0] for e in failed))
        return Vulnerability(
            id="tls-server-library",
            title=f"the server runs an OpenSSL with a wrong ML-KEM ({names})",
            target=target,
            # As in tls-key-share-checks, which finds the same flaw from outside.
            severity=Severity.LOW if all(map(_only_unchecked_keys, failed)) else Severity.MEDIUM,
            evidence=tuple(failed),
            references=self.info.references,
        )
