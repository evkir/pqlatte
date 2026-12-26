"""The pack that joins a handshake with the library behind it, with fakes for both ends."""

import os
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pqlatte import cli, fo, server_process, wycheproof
from pqlatte.builtin_packs import tls_server_library
from pqlatte.builtin_packs.tls_server_library import TlsServerLibraryPack, check_library, digests
from pqlatte.cbom import to_cbom
from pqlatte.engines import musl, server_library
from pqlatte.engines.harness import HarnessError
from pqlatte.engines.kem_harness import HarnessRefused, Hello
from pqlatte.engines.openssl import Handshake, Selection
from pqlatte.evidence import Evidence, EvidenceKind
from pqlatte.fo import Scheme
from pqlatte.packs import RunContext, load_packs
from pqlatte.report import PackRun, Report
from pqlatte.server_process import Library, LibraryUnknown, Server
from pqlatte.tls import Offer
from pqlatte.tls_suites import Suite, Version
from pqlatte.verdict import Verdict

SERVER = Server(20, "nginx", Library("/lib/libcrypto.so.3", 5), Library("/lib/libssl.so.3", 6))
UPDATED = Server(30, "nginx", Library("/lib/libcrypto.so.3", 9), Library("/lib/libssl.so.3", 6))
RESTARTED = Server(31, "nginx", SERVER.libcrypto, SERVER.libssl)
SHA = "ab" * 32


class FakeEngine:
    name = "fake"
    addresses: tuple[str, ...] = ()
    starttls: str | None = None

    def __init__(self, groups: tuple[str, ...]) -> None:
        self.groups = groups

    def handshake(self, host: str, port: int, offer: Offer, timeout_s: float) -> Handshake:
        group = next((g for g in self.groups if g in offer.groups), None)
        alert = None if group else "handshake_failure"
        return Handshake(ok=bool(group), group=group, hrr=False, peer_alert=alert, transcript="")

    def suites(self, version: Version) -> tuple[Suite, ...]:
        return ()

    def select(
        self, host: str, port: int, version: Version, suites: tuple[Suite, ...], timeout_s: float
    ) -> Selection:
        return Selection(Version.TLS1_2, None, None, None)


def checks(*levels: int, broken: int = 0) -> list[Evidence]:
    out = [Evidence(kind=EvidenceKind.LIBRARY, engine="x", summary="nginx runs it")]
    for level in levels:
        failed = (3,) if level == broken else ()
        result = wycheproof.KatResult(level=level, total=9, failed=failed)
        out.append(wycheproof.to_evidence(result, "openssl"))
    return [e.model_copy(update={"artifact_sha256": SHA}) for e in out]


def run(
    *found: Server | LibraryUnknown,
    groups: tuple[str, ...] = ("X25519MLKEM768",),
    broken: int = 0,
    error: Exception | None = None,
) -> tuple[PackRun, list[list[int]]]:
    asked: list[list[int]] = []
    answers = iter(found)

    def find(where: tuple[str, ...], port: int, timeout_s: float, starttls: str | None) -> Server:
        assert (where, port, starttls) == (("192.0.2.1",), 443, None)
        got = next(answers)
        if isinstance(got, LibraryUnknown):
            raise got
        return got

    def check(server: Server, levels: list[int], timeout_s: float) -> list[Evidence]:
        asked.append(levels)
        if error:
            raise error
        return checks(*levels, broken=broken)

    pack = TlsServerLibraryPack(lambda: FakeEngine(groups), find, check)
    ctx = RunContext(target="192.0.2.1", peer_profiles=("pq-first", "nist-pq-first"))
    info = pack.info
    return PackRun.from_results(info.name, info.version, ctx.target, pack.run(ctx)), asked


def test_verified() -> None:
    got, asked = run(SERVER, RESTARTED)  # another worker with the same file is fine
    assert asked == [[768]]
    assert got.verdict is not None
    assert (got.verdict.floor, got.verdict.ceiling) == (Verdict.VERIFIED, Verdict.VERIFIED)
    kinds = {e.kind for e in got.findings[0].evidence}
    assert kinds >= {EvidenceKind.SELECTED_GROUP, EvidenceKind.LIBRARY, EvidenceKind.KAT}
    assert {e.artifact_sha256 for e in got.checks} == {SHA}
    assert not got.vulnerabilities


def test_each_client_depends_on_its_own_parameter_set() -> None:
    groups = ("SecP384r1MLKEM1024", "X25519MLKEM768")
    got, asked = run(SERVER, SERVER, groups=groups, broken=1024)
    assert asked == [[768, 1024]]
    assert got.verdict is not None
    assert got.verdict.per_peer == {
        "pq-first": Verdict.VERIFIED,
        "nist-pq-first": Verdict.NEGOTIATED,
    }
    assert got.findings[1].reason == "the server's ML-KEM-1024 is wrong"
    assert [v.id for v in got.vulnerabilities] == ["tls-server-library"]
    assert "(ML-KEM-1024)" in got.vulnerabilities[0].title


@pytest.mark.parametrize(
    ("found", "error", "why"),
    [
        ([LibraryUnknown("run it with sudo")], None, "run it with sudo"),
        ([SERVER], HarnessError("no answer"), "no answer"),
        ([SERVER], LibraryUnknown("does not start"), "does not start"),
        ([SERVER, LibraryUnknown("gone")], None, "gone"),
        ([SERVER, UPDATED], None, "changed its library"),
    ],
)
def test_a_missing_link_leaves_the_handshake_verdict(
    found: list[Server | LibraryUnknown], error: Exception | None, why: str
) -> None:
    got, _ = run(*found, error=error)
    assert got.verdict is not None
    assert (got.verdict.floor, got.verdict.ceiling) == (Verdict.NEGOTIATED, Verdict.NEGOTIATED)
    assert why in str(got.findings[0].reason)
    assert why in got.checks[-1].summary
    assert got.checks[-1].kind is EvidenceKind.ERROR


def test_nothing_to_verify_on_a_classical_server() -> None:
    got, asked = run(SERVER, groups=("X25519",))
    assert asked == []
    assert got.verdict is not None
    assert got.verdict.ceiling is Verdict.ABSENT
    assert got.checks[-1].summary.endswith("no client negotiated ML-KEM")


def test_text_and_cbom_show_verdict_and_checks() -> None:
    got, _ = run(SERVER, SERVER)
    report = Report(started_at=got.checks[0].observed_at, runs=(got,))
    verdict, library = cli._text(report).splitlines()[:2]
    assert "verified..verified" in verdict
    assert "passed\tnginx runs it | ML-KEM-768: all 9" in library
    bom = str(to_cbom(report, {got.pack: TlsServerLibraryPack.info.surfaces}))
    assert "X25519MLKEM768" in bom


class FakeHarness:
    """In the place of the adapter's process: sizes and rejection keys as in FIPS 203."""

    pid = 4321
    made: tuple[Any, ...] = ()

    def __init__(self, argv: list[str], timeout_s: float, **how: Any) -> None:
        FakeHarness.made = (argv, how)

    def keygen(self, level: int, seed: bytes) -> tuple[bytes, bytes]:
        return bytes(fo.ek_bytes(level)), seed.rjust(fo.dk_bytes(level), b"\0")

    def encaps(self, level: int, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
        if ek != bytes(fo.ek_bytes(level)):
            raise HarnessRefused("key")
        return bytes(fo.CIPHERTEXT_BYTES[level]), b"K" * 32

    def decaps(self, level: int, dk: bytes, c: bytes) -> bytes:
        return fo.implicit_rejection_key(Scheme.MLKEM, level, dk, c) if any(c) else b"K" * 32

    def __enter__(self) -> "FakeHarness":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def hello(self) -> Hello:
        return Hello(scheme=Scheme.MLKEM, impl="openssl-3.9.9")


@pytest.fixture
def library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Server:
    """A server's library file, and a harness that seems to have loaded its copy."""
    file = tmp_path / "20" / "root" / "lib" / "libcrypto.so.3"
    file.parent.mkdir(parents=True)
    file.write_bytes(b"library")
    monkeypatch.setattr(server_process, "PROC", tmp_path)
    monkeypatch.setattr(server_library, "KemHarness", FakeHarness)

    def loaded(server: Server, to: Path) -> str:
        (tmp_path / "4321").mkdir(exist_ok=True)
        line = f"7f00-7f01 r-xp 00000000 08:01 1    {to}\n"
        (tmp_path / "4321" / "maps").write_text(line)
        return copy(server, to)

    copy = server_process.copy
    monkeypatch.setattr(server_process, "copy", loaded)
    mine = Library("/lib/libcrypto.so.3", file.stat().st_ino)
    return Server(20, "nginx", mine, SERVER.libssl, "~0x20")


def test_check_library(library: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setenv("OPENSSL_MODULES", "/somewhere")
    monkeypatch.setenv("LD_PRELOAD", "x.so")
    monkeypatch.setattr(wycheproof, "vectors", lambda level: MALFORMED)
    monkeypatch.setattr(wycheproof, "_check", lambda *_: True)
    monkeypatch.setattr(wycheproof, "encaps_vectors", lambda level: MALFORMED)
    out = check_library(library, [512], 5)
    assert "nginx (pid 20) runs /lib/libcrypto.so.3, openssl-3.9.9" in out[0].summary
    assert digests(tuple(out)) == {
        "512 encapsulation": "passed total=2 failed=- rejection=0",
        "512 decapsulation": "passed total=2 failed=- rejection=0",
        "512 rejection": "passed roundtrip=1 checked=768 accepted=0 wrong=0",
    }
    assert len({e.artifact_sha256 for e in out}) == 1
    argv, how = FakeHarness.made
    assert argv[1:4] == ["-m", "pqlatte.adapters.openssl", "kem"]
    assert not Path(argv[4]).exists()  # the copy is gone
    assert how["user"] is None
    assert how["env"]["OPENSSL_CONF"] == os.devnull
    assert how["env"]["OPENSSL_ia32cap"] == "~0x20"
    assert not {"OPENSSL_MODULES", "LD_PRELOAD", "LD_LIBRARY_PATH"} & how["env"].keys()


def test_a_library_from_alpine_runs_here_and_the_report_says_so(
    library: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []

    def prepare(image: bytes, folder: Path) -> Path:
        assert image == b"library"
        file = folder / "libc.musl-x86_64.so.1"
        file.write_bytes(b"")
        return file

    def hello(_: object) -> Hello:
        where = Path(FakeHarness.made[1]["env"]["LD_LIBRARY_PATH"])
        seen.append([f.name for f in where.iterdir()])
        return Hello(scheme=Scheme.MLKEM, impl="openssl-3.9.9")

    monkeypatch.setattr(musl, "prepare", prepare)
    monkeypatch.setattr(FakeHarness, "hello", hello)
    (about,) = check_library(library, [], 5)
    # Not the copy of libcrypto: the harness could take it for the system's.
    assert seen[0] == ["libc.musl-x86_64.so.1"]
    assert about.data["built_for"] == "musl"
    assert "(built for musl, tested on this machine's C library), openssl-3.9.9" in about.summary


MALFORMED = [
    {"tcId": 1, "ek": "00", "m": "00", "result": "invalid"},
    {"tcId": 2, "ek": "ff" * 800, "m": "00" * 32, "result": "invalid"},
]


@pytest.mark.parametrize(("sudo", "user"), [("1000", 1000), ("0", 65534), ("", 65534)])
def test_root_never_runs_the_servers_code(
    library: Server, monkeypatch: pytest.MonkeyPatch, sudo: str, user: int
) -> None:
    owners: list[int] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda _, uid, __: owners.append(uid))
    monkeypatch.setenv("SUDO_UID", sudo)
    with server_library.open_library(library, 5):
        pass
    assert FakeHarness.made[1]["user"] == user
    assert owners == [user] * 3  # the copy, its folder, and the one for a C library


def test_the_wrong_library_in_the_harness_is_an_error(
    library: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    maps = "7f00-7f01 r-xp 00000000 08:01 1    /usr/lib/libcrypto.so.3\n"
    copy = server_process.copy

    def other(server: Server, to: Path) -> str:
        digest = copy(server, to)
        (server_process.PROC / "4321" / "maps").write_text(maps)
        return digest

    monkeypatch.setattr(server_process, "copy", other)
    with (
        pytest.raises(HarnessError, match="not the server's library"),
        server_library.open_library(library, 5),
    ):
        pass


def test_a_library_that_does_not_start(library: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    def hello(_: object) -> Hello:
        raise HarnessError("harness exited (rc=2)")

    monkeypatch.setattr(FakeHarness, "hello", hello)
    with (
        pytest.raises(LibraryUnknown, match="another machine or C library"),
        server_library.open_library(library, 5),
    ):
        pass


def test_opt_in() -> None:
    pack = load_packs().packs["tls-server-library"]
    assert pack.opt_in
    result = CliRunner().invoke(cli.app, ["packs", "show", "tls-server-library"])
    assert "opt-in: runs only with --pack" in result.output


def test_default_check_is_the_real_one() -> None:
    pack = TlsServerLibraryPack()
    assert pack._check is tls_server_library.check_library
    assert pack._find is server_process.find


@pytest.mark.parametrize(
    ("failed", "operation", "severity"),
    [
        ((2,), "encapsulation", "low"),  # a malformed key was taken
        ((2, 501), "encapsulation", "medium"),  # and a valid one gave a wrong answer
        ((2,), "decapsulation", "medium"),
    ],
)
def test_severity(failed: tuple[int, ...], operation: Any, severity: str) -> None:
    valid = next(t for t in wycheproof.encaps_vectors(768) if t["result"] == "valid")["tcId"]
    ids = tuple(valid if i == 501 else i for i in failed)
    result = wycheproof.KatResult(level=768, total=9, failed=ids, operation=operation)
    ev = wycheproof.to_evidence(result, "x")
    assert TlsServerLibraryPack()._vulnerability("h", [ev]).severity.value == severity
