"""FAIR-style Monte Carlo for annualised loss. Pure standard library (no numpy).

Model per simulated year:
- event frequency λ ~ PERT(min, most likely, max) events/year
- number of events N ~ Poisson(λ)
- loss per event ~ PERT(min, most likely, max) in currency units
- annual loss = Σ losses of the N events

Treatments scale frequency and/or magnitude by a reduction factor. Runs are seeded, so the same
inputs always give the same results (no stored outputs: everything is derived on read).
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

LAMBDA_SHAPE = 4.0  # standard PERT


@dataclass(frozen=True)
class Range:
    low: float
    mode: float
    high: float

    def __post_init__(self) -> None:
        if not (0 <= self.low <= self.mode <= self.high):
            raise ValueError("Ranges need 0 ≤ minimum ≤ most likely ≤ maximum.")

    def scaled(self, factor: float) -> Range:
        return Range(self.low * factor, self.mode * factor, self.high * factor)

    @property
    def mean(self) -> float:
        return (self.low + LAMBDA_SHAPE * self.mode + self.high) / (LAMBDA_SHAPE + 2)


def pert(rng: random.Random, r: Range) -> float:
    if r.high == r.low:
        return r.low
    span = r.high - r.low
    alpha = 1 + LAMBDA_SHAPE * (r.mode - r.low) / span
    beta = 1 + LAMBDA_SHAPE * (r.high - r.mode) / span
    return r.low + rng.betavariate(alpha, beta) * span


def poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:  # normal approximation keeps large frequencies fast
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


@dataclass
class Result:
    losses: list[float]  # sorted annual losses
    iterations: int
    expected_events: float

    @property
    def ale(self) -> float:
        return sum(self.losses) / self.iterations

    def percentile(self, q: float) -> float:
        if not self.losses:
            return 0.0
        idx = min(len(self.losses) - 1, max(0, math.ceil(q * len(self.losses)) - 1))
        return self.losses[idx]

    @property
    def p50(self) -> float:
        return self.percentile(0.5)

    @property
    def p90(self) -> float:
        return self.percentile(0.9)

    @property
    def p95(self) -> float:
        return self.percentile(0.95)

    @property
    def p99(self) -> float:
        return self.percentile(0.99)

    @property
    def p_any_loss(self) -> float:
        return sum(1 for x in self.losses if x > 0) / self.iterations

    def exceedance(self, threshold: float) -> float:
        """P(annual loss > threshold)."""
        return sum(1 for x in self.losses if x > threshold) / self.iterations

    def curve(self, points: list[float]) -> list[float]:
        return [round(100 * self.exceedance(p), 2) for p in points]


def simulate(
    frequency: Range, magnitude: Range, *, iterations: int = 5000, seed: int = 0
) -> Result:
    if not 100 <= iterations <= 100_000:
        raise ValueError("Use between 100 and 100,000 iterations.")
    # Seeded, reproducible statistics; nothing here is security-sensitive.
    rng = random.Random(seed)  # noqa: S311  # nosec B311
    losses = []
    events = 0
    for _ in range(iterations):
        n = poisson(rng, pert(rng, frequency))
        events += n
        losses.append(sum(pert(rng, magnitude) for _ in range(n)))
    losses.sort()
    return Result(losses, iterations, events / iterations)


@dataclass
class Comparison:
    name: str
    annual_cost: float
    result: Result
    baseline_ale: float
    extra: dict[str, float] = field(default_factory=dict)

    @property
    def ale_reduction(self) -> float:
        return self.baseline_ale - self.result.ale

    @property
    def net_benefit(self) -> float:
        return self.ale_reduction - self.annual_cost

    @property
    def rosi(self) -> float | None:
        """Return on security investment = (risk reduction − cost) / cost."""
        if self.annual_cost <= 0:
            return None
        return self.net_benefit / self.annual_cost


def curve_points(results: list[Result], n: int = 12) -> list[float]:
    """Loss thresholds spanning 0 … the largest p99 across results (rounded to 2 sig. figs)."""
    top = max((r.percentile(0.99) for r in results), default=0.0)
    if top <= 0:
        return [0.0]
    out = []
    for i in range(n):
        v = top * i / (n - 1)
        if v > 0:
            digits = -math.floor(math.log10(v)) + 1
            v = round(v, digits)
        out.append(v)
    return out
