import pytest

from pqlatte import client_fo, fo
from pqlatte.client_fo import ClientScan, Probe, Reaction

RANK = {512: 2, 768: 3, 1024: 4}


@pytest.mark.parametrize("level", sorted(RANK))
def test_geometry_matches_fips_203(level: int) -> None:
    du, dv = client_fo.widths(level)
    total = fo.CIPHERTEXT_BYTES[level]
    assert client_fo.c2_bytes(level) == 32 * dv
    assert client_fo.c2_start(level) == 32 * du * RANK[level]
    assert client_fo.c2_start(level) + client_fo.c2_bytes(level) == total


@pytest.mark.parametrize("level", sorted(RANK))
def test_every_coefficient_probe_is_one_bit_inside_c2(level: int) -> None:
    total = fo.CIPHERTEXT_BYTES[level]
    seen = set()
    for index in range(client_fo.COEFFICIENTS):
        pos, mask = client_fo.coefficient_probe(level, index)
        assert client_fo.c2_start(level) <= pos < total
        assert mask.bit_count() == 1
        seen.add((pos, mask))
    assert len(seen) == client_fo.COEFFICIENTS


def test_last_coefficient_lands_on_the_last_byte() -> None:
    for level in RANK:
        pos, _ = client_fo.coefficient_probe(level, client_fo.COEFFICIENTS - 1)
        assert pos == fo.CIPHERTEXT_BYTES[level] - 1


def test_coefficient_probe_rejects_an_index_outside_the_polynomial() -> None:
    with pytest.raises(ValueError, match="outside"):
        client_fo.coefficient_probe(768, client_fo.COEFFICIENTS)


def test_widths_rejects_an_unknown_level() -> None:
    with pytest.raises(ValueError, match="unknown level"):
        client_fo.widths(777)


def test_probes_are_spread_and_reach_both_ends() -> None:
    chosen = client_fo.probes(768, 8)
    assert len(chosen) == 8
    assert len(set(chosen)) == 8
    assert chosen[0] == client_fo.coefficient_probe(768, 0)
    assert chosen[-1] == client_fo.coefficient_probe(768, client_fo.COEFFICIENTS - 1)


def test_a_single_probe_goes_to_the_tail_where_the_known_bug_is() -> None:
    for level in (768, 1024):
        assert client_fo.probes(level, 1) == (
            client_fo.coefficient_probe(level, client_fo.COEFFICIENTS - 1),
        )


def test_a_probe_of_ml_kem_1024_reaches_the_bytes_wolfssl_skips() -> None:
    # wolfSSL AVX2 compares 1536 of 1568 bytes, so a probe has to land past 1535.
    tail = [pos for pos, _ in client_fo.probes(1024, 8) if pos >= 1536]
    assert tail


@pytest.mark.parametrize("count", [0, client_fo.COEFFICIENTS + 1])
def test_probes_rejects_an_impossible_count(count: int) -> None:
    with pytest.raises(ValueError, match="count must be"):
        client_fo.probes(768, count)


def test_level_of_known_and_unknown_groups() -> None:
    assert client_fo.level_of("X25519MLKEM768") == 768
    assert client_fo.level_of("SecP384r1MLKEM1024") == 1024
    # The SSH key exchanges of RFC 10042 carry one too.
    assert client_fo.level_of("mlkem768x25519-sha256") == 768
    assert client_fo.level_of("mlkem1024nistp384-sha384") == 1024
    with pytest.raises(ValueError, match="no ML-KEM ciphertext"):
        client_fo.level_of("X25519")
    with pytest.raises(ValueError, match="carries no ML-KEM ciphertext"):
        client_fo.level_of("curve25519-sha256")


def _scan(control: Reaction, *results: Probe, group: str = "X25519MLKEM768") -> ClientScan:
    return ClientScan(
        group=group, level=client_fo.level_of(group), control=control, results=results
    )


def test_a_client_that_aborts_every_probe_passes() -> None:
    scan = _scan(
        Reaction.FINISHED,
        Probe(position=1000, mask=1, reaction=Reaction.ABORTED),
        Probe(position=1050, mask=2, reaction=Reaction.ABORTED),
    )
    assert scan.usable
    assert scan.checked == 2
    assert scan.accepted == ()
    assert scan.passed
    assert scan.name == "ML-KEM-768"


def test_a_finished_probe_is_an_accepted_ciphertext() -> None:
    scan = _scan(
        Reaction.FINISHED,
        Probe(position=1000, mask=1, reaction=Reaction.ABORTED),
        Probe(position=1087, mask=16, reaction=Reaction.FINISHED),
    )
    assert scan.accepted == (1087,)
    assert not scan.passed


def test_without_a_control_handshake_nothing_is_judged() -> None:
    scan = _scan(Reaction.ABORTED, Probe(position=1000, mask=1, reaction=Reaction.ABORTED))
    assert not scan.usable
    assert not scan.passed
    assert client_fo.digest(scan) == "inconclusive control=aborted"


def test_unclear_probes_are_not_counted_as_checked() -> None:
    scan = _scan(
        Reaction.FINISHED,
        Probe(position=1000, mask=1, reaction=Reaction.UNCLEAR),
        Probe(position=1001, mask=1, reaction=Reaction.NO_PQ_SHARE),
    )
    assert scan.unclear == (1000, 1001)
    assert scan.checked == 0
    assert not scan.passed


def test_digest_reports_state_counts_and_spans() -> None:
    passed = _scan(Reaction.FINISHED, Probe(position=1000, mask=1, reaction=Reaction.ABORTED))
    assert client_fo.digest(passed) == "passed control=finished checked=1 accepted=0"
    failed = _scan(
        Reaction.FINISHED,
        Probe(position=1000, mask=1, reaction=Reaction.FINISHED),
        Probe(position=1087, mask=16, reaction=Reaction.FINISHED),
        Probe(position=1050, mask=4, reaction=Reaction.UNCLEAR),
    )
    assert client_fo.digest(failed) == (
        "failed control=finished checked=2 accepted=2[1000..1087] unclear=1[1050..1050]"
    )


def test_scan_is_frozen() -> None:
    scan = _scan(Reaction.FINISHED)
    with pytest.raises(ValueError, match="frozen"):
        scan.group = "MLKEM768"  # type: ignore[misc]
