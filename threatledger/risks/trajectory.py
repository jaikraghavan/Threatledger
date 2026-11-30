"""Residual-risk trajectory and projection from the score history (derived, never stored).

The residual score is a step function that changes only when someone rescores the risk. We sample
it at each change and today, fit a least-squares line over the last year, and project it to the
risk's target date (or 90 days ahead) clamped to the matrix scale.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

STABLE_PER_30D = 0.25
WINDOW_DAYS = 365


@dataclass
class Trajectory:
    trend: str  # improving | worsening | stable | insufficient
    slope_30d: float | None
    current: int
    horizon: date
    projected: float | None

    @property
    def label(self) -> str:
        return {
            "improving": "Improving",
            "worsening": "Worsening",
            "stable": "Stable",
            "insufficient": "Not enough history",
        }[self.trend]


def compute(
    changes: list[tuple[date, int]],
    *,
    current: int,
    today: date,
    target: date | None,
    max_score: int,
) -> Trajectory:
    horizon = target if target and target > today else today + timedelta(days=90)
    points = [(d, s) for d, s in changes if (today - d).days <= WINDOW_DAYS]
    points.append((today, current))
    if len({d for d, _ in points}) < 2:
        return Trajectory("insufficient", None, current, horizon, None)
    origin = points[0][0]
    xs = [(d - origin).days for d, _ in points]
    ys = [float(s) for _, s in points]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / sxx if sxx else 0.0
    slope_30d = round(slope * 30, 2)
    if abs(slope_30d) < STABLE_PER_30D:
        trend = "stable"
    else:
        trend = "improving" if slope_30d < 0 else "worsening"
    projected = current + slope * (horizon - today).days
    projected = round(min(max(projected, 1.0), float(max_score)), 1)
    return Trajectory(trend, slope_30d, current, horizon, projected)


def for_risk(risk: object, matrix_size: int, today: date) -> Trajectory:
    history = list(risk.score_history.order_by("changed_at", "id"))  # type: ignore[attr-defined]
    changes = [(h.changed_at.date(), h.residual_score) for h in history]
    return compute(
        changes,
        current=risk.residual_likelihood * risk.residual_impact,  # type: ignore[attr-defined]
        today=today,
        target=risk.target_date,  # type: ignore[attr-defined]
        max_score=matrix_size * matrix_size,
    )
