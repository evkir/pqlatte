import pytest

from pqlatte.limits import RateLimiter


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += s


def test_connections_are_spaced_evenly_and_never_burst() -> None:
    clock = Clock()
    limiter = RateLimiter(30, clock, clock.sleep)
    starts = []
    for idle in (0, 0, 0.5, 60, 0):
        clock.now += idle
        limiter.acquire()
        starts.append(clock.now - 100)
    assert starts == [0, 2, 4, 64, 66]
    assert limiter.count == 5


def test_rejects_a_zero_rate() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        RateLimiter(0)
