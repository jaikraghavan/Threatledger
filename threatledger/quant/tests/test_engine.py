from __future__ import annotations

import random

import pytest

from threatledger.quant import engine
from threatledger.quant.engine import Range


def test_range_validation_and_mean():
    with pytest.raises(ValueError, match="minimum"):
        Range(5, 2, 10)
    assert Range(0, 3, 6).mean == 3
    assert Range(2, 2, 2).scaled(0.5) == Range(1, 1, 1)


def test_pert_stays_in_bounds_and_centres_on_mode():
    rng = random.Random(1)  # noqa: S311
    r = Range(10, 20, 100)
    xs = [engine.pert(rng, r) for _ in range(20000)]
    assert min(xs) >= 10 and max(xs) <= 100
    assert abs(sum(xs) / len(xs) - r.mean) < 0.6


def test_poisson_mean():
    rng = random.Random(2)  # noqa: S311
    for lam in (0.3, 4, 50):
        xs = [engine.poisson(rng, lam) for _ in range(20000)]
        assert abs(sum(xs) / len(xs) - lam) < max(0.05, lam * 0.03)
    assert engine.poisson(rng, 0) == 0


def test_simulation_matches_expected_loss_and_is_reproducible():
    freq, mag = Range(0.5, 1, 2), Range(10_000, 50_000, 200_000)
    a = engine.simulate(freq, mag, iterations=20000, seed=7)
    b = engine.simulate(freq, mag, iterations=20000, seed=7)
    assert a.losses == b.losses
    expected = freq.mean * mag.mean
    assert abs(a.ale - expected) / expected < 0.05
    assert a.percentile(0.5) <= a.percentile(0.9) <= a.percentile(0.99)
    assert 0 < a.p_any_loss < 1 and a.exceedance(0) == a.p_any_loss
    with pytest.raises(ValueError, match="iterations"):
        engine.simulate(freq, mag, iterations=10)


def test_comparison_and_rosi():
    base = engine.simulate(Range(1, 2, 4), Range(10, 20, 40), seed=1)
    treated = engine.simulate(Range(0.5, 1, 2), Range(10, 20, 40), seed=1)
    c = engine.Comparison("EDR", 10, treated, base.ale)
    assert c.ale_reduction > 0 and c.net_benefit == c.ale_reduction - 10
    assert c.rosi == pytest.approx(c.net_benefit / 10)
    assert engine.Comparison("free", 0, treated, base.ale).rosi is None


def test_curve_points():
    r = engine.simulate(Range(1, 1, 1), Range(100, 100, 100), seed=3)
    pts = engine.curve_points([r], n=5)
    assert pts[0] == 0 and len(pts) == 5 and pts == sorted(pts)
    assert r.curve([0]) == [round(100 * r.p_any_loss, 2)]
    assert engine.curve_points([]) == [0.0]
