"""Check that the time a function takes grows with its input, not with the square of it."""

from __future__ import annotations

import time
from collections.abc import Callable


def _best_time(run: Callable[[int], object], size: int) -> float:
    times: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        run(size)
        times.append(time.perf_counter() - start)
    return min(times)


def assert_linear(run: Callable[[int], object], size: int) -> None:
    """Compare the time for ``size`` with the time for a quarter of it.

    A linear function takes about 4 times as long and a quadratic one about 16 times. The result
    does not depend on the speed of the machine.
    """
    small = _best_time(run, size // 4)
    large = _best_time(run, size)
    assert large < 9 * small + 0.01, f"{large:.4f}s, and {small:.4f}s for a quarter of the input"
