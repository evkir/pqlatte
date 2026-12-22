"""Rate limit for connections to network targets."""

import time
from collections.abc import Callable


class RateLimiter:
    """Spaces connections evenly: no bursts, even after an idle time.

    One limiter serves a whole scan, so the limit holds for all targets together.
    """

    def __init__(
        self,
        per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if per_minute < 1:
            raise ValueError("per_minute must be at least 1")
        self._interval = 60 / per_minute
        self._clock = clock
        self._sleep = sleep
        self._next = clock()
        self.count = 0

    def acquire(self) -> None:
        """Wait until the next connection may start, and count it."""
        wait = self._next - self._clock()
        if wait > 0:
            self._sleep(wait)
        self._next = max(self._next, self._clock()) + self._interval
        self.count += 1
