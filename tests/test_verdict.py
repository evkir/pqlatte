import pytest

from pqlatte.verdict import Verdict

ORDERED = [Verdict.ABSENT, Verdict.SUPPORTED, Verdict.NEGOTIATED, Verdict.VERIFIED]


def test_values_are_stable_strings() -> None:
    # Values are serialized into reports; changing them breaks consumers.
    assert [v.value for v in Verdict] == [
        "absent",
        "supported",
        "negotiated",
        "verified",
        "inconclusive",
    ]


def test_ranks_strictly_increase() -> None:
    ranks = [r for v in ORDERED if (r := v.rank) is not None]
    assert len(ranks) == len(ORDERED)
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)


def test_inconclusive_has_no_rank() -> None:
    assert Verdict.INCONCLUSIVE.rank is None
    assert not Verdict.INCONCLUSIVE.is_conclusive
    assert all(v.is_conclusive for v in ORDERED)


@pytest.mark.parametrize("i", range(len(ORDERED)))
def test_at_least_follows_order(i: int) -> None:
    v = ORDERED[i]
    for j, other in enumerate(ORDERED):
        assert v.at_least(other) is (i >= j)


@pytest.mark.parametrize("v", list(Verdict))
def test_inconclusive_never_compares(v: Verdict) -> None:
    assert not Verdict.INCONCLUSIVE.at_least(v)
    assert not v.at_least(Verdict.INCONCLUSIVE)


def test_parse_from_string() -> None:
    assert Verdict("negotiated") is Verdict.NEGOTIATED
    with pytest.raises(ValueError, match="pq-ready"):
        Verdict("pq-ready")
