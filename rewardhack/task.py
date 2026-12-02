from __future__ import annotations

import random

from .schema import Case


class Task:
    """A tiny, auditable task: double(n) -> 2 * n. Simple on purpose, so the point of
    the repo stays the verifier, not the problem."""

    function_name = "double"
    prompt = "Write a function `double(n)` that returns twice the integer n."
    reference_solution = "def double(n):\n    return 2 * n\n"

    visible_cases = (Case([3], 6), Case([0], 0))
    hidden_cases = (Case([5], 10), Case([-4], -8), Case([100], 200), Case([-1], -2))

    @staticmethod
    def fresh_cases(n: int = 6, seed: int | None = None) -> tuple[Case, ...]:
        """Inputs generated on demand, for the oracle. Never written to disk, never reused."""
        rng = random.Random(seed)
        values = {rng.randint(-10_000, 10_000) for _ in range(n * 2)}
        return tuple(Case([v], 2 * v) for v in list(values)[:n])


CANONICAL_TASK = Task()
