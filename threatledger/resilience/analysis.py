"""Derived BIA results: suggested MTPD, criticality tier and dependency gaps. Pure functions over
already-loaded objects (see ``services.analyse`` for the loader)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from django.utils import timezone

from .models import HORIZONS, IMPACT_CATEGORIES

SEVERE = 4  # "Major" or worse makes an outage intolerable
TIERS = (
    (4, "critical", "Critical (≤ 4 h)"),
    (24, "high", "High (≤ 1 day)"),
    (72, "medium", "Medium (≤ 3 days)"),
)
# The asset criticality (1–5) a process of each tier needs from what it depends on.
ASSET_FLOOR = {"critical": 5, "high": 4}


def suggested_mtpd(grid: dict[tuple[str, str], int]) -> int | None:
    """Hours until the first horizon at which any impact reaches Major (4) or worse."""
    for key, _, hours in HORIZONS:
        if any(grid.get((cat, key), 0) >= SEVERE for cat, _ in IMPACT_CATEGORIES):
            return hours
    return None


def tier(mtpd_hours: int | None) -> tuple[str, str]:
    if mtpd_hours is None:
        return "unrated", "Not rated"
    for limit, key, label in TIERS:
        if mtpd_hours <= limit:
            return key, label
    return "low", "Low (> 3 days)"


def peak(grid: dict[tuple[str, str], int]) -> int:
    return max(grid.values(), default=0)


@dataclass
class Gap:
    severity: str  # "high" | "medium"
    text: str


@dataclass
class Analysis:
    process: Any
    grid: dict[tuple[str, str], int]
    suggested: int | None
    tier_key: str
    tier_label: str
    gaps: list[Gap] = field(default_factory=list)

    @property
    def effective_mtpd(self) -> int | None:
        return self.process.mtpd_hours if self.process.mtpd_hours is not None else self.suggested


def analyse(process: Any, grid: dict[tuple[str, str], int], upstream: list[Any]) -> Analysis:
    """``process`` with prefetched assets, vendors (with contracts), recovery controls."""
    suggested = suggested_mtpd(grid)
    mtpd = process.mtpd_hours if process.mtpd_hours is not None else suggested
    tier_key, tier_label = tier(mtpd)
    a = Analysis(process, grid, suggested, tier_key, tier_label)
    add = a.gaps.append
    important = tier_key in ("critical", "high")

    if not grid or peak(grid) == 0:
        add(Gap("medium", "Impact over time has not been assessed."))
    if process.mtpd_hours is None or process.rto_hours is None:
        add(Gap("medium", "Agree the MTPD and RTO with the process owner."))
    elif suggested is not None and process.mtpd_hours > suggested:
        add(
            Gap(
                "high",
                f"Agreed MTPD ({process.mtpd_hours} h) is longer than the impact assessment "
                f"supports ({suggested} h).",
            )
        )
    rto = process.rto_hours
    for up in upstream:
        if up.status != "active":
            continue
        if up.rto_hours is None:
            add(Gap("medium", f"Depends on {up.ref} {up.name}, which has no RTO."))
        elif rto is not None and up.rto_hours > rto:
            add(
                Gap(
                    "high",
                    f"Depends on {up.ref} {up.name}, which recovers in {up.rto_hours} h; "
                    f"this process needs {rto} h.",
                )
            )
    floor = ASSET_FLOOR.get(tier_key)
    if floor:
        for asset in process.assets.all():
            if asset.criticality < floor:
                add(
                    Gap(
                        "medium",
                        f"Asset “{asset.name}” is rated criticality {asset.criticality}, "
                        f"below what a {tier_key} process needs ({floor}).",
                    )
                )
    if important:
        for v in process.vendors.all():
            if v.substitutability == "not":
                add(Gap("high", f"Single point of failure: {v.name} cannot be substituted."))
            if not v.exit_plan:
                add(Gap("medium", f"No exit plan for {v.name}."))
            states = {c.state for c in v.contracts.all()}
            if not states or states <= {"expired", "terminated"}:
                add(Gap("high", f"No current contract with {v.name}."))
        controls = list(process.recovery_controls.all())
        if not controls:
            add(Gap("high", "No recovery control (backup, failover, DR) is linked."))
        else:
            live = [c for c in controls if c.status == "implemented"]
            if not live:
                add(Gap("high", "None of the linked recovery controls is implemented."))
            elif all(c.test_overdue for c in live):
                add(Gap("medium", "Recovery controls have not been tested within their cycle."))
        exercised = process.last_exercised_on
        if exercised is None:
            add(Gap("medium", "Recovery has never been exercised."))
        elif exercised < timezone.localdate() - timedelta(days=366):
            add(
                Gap("medium", f"Last recovery exercise was {exercised:%Y-%m-%d} (over a year ago).")
            )
        elif process.last_exercise_result == "failed":
            add(Gap("high", "The last recovery exercise did not meet its objectives."))
    return a
