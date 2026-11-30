"""Quantification rules: scenario CRUD (audited) and derived simulation results."""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from typing import Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import QuerySet

from threatledger.accounts.permissions import can, current_organisation
from threatledger.accounts.roles import Cap
from threatledger.audit.models import Action
from threatledger.audit.services import diff, record, snapshot
from threatledger.core.refs import next_ref

from . import engine
from .models import Scenario, Treatment


class QuantError(ValueError):
    """A business rule was violated (shown to the user)."""


NOISE = ("updated_at", "created_at", "updated_by", "created_by")
FIELDS = (
    "name",
    "description",
    "risk",
    "currency",
    "freq_low",
    "freq_mode",
    "freq_high",
    "loss_low",
    "loss_mode",
    "loss_high",
    "iterations",
    "rationale",
)
TREATMENT_FIELDS = (
    "name",
    "control",
    "annual_cost",
    "frequency_reduction",
    "loss_reduction",
    "notes",
)


def _changes(before: dict[str, Any], obj: Any) -> dict[str, Any]:
    changes = diff(before, snapshot(obj))
    for noise in NOISE:
        changes.pop(noise, None)
    return changes


def visible_scenarios(user: Any) -> QuerySet[Scenario]:
    org = current_organisation(user)
    if org is None or not can(user, Cap.VIEW_RISKS):
        return Scenario.objects.none()
    return Scenario.objects.filter(organisation=org)


def can_edit(user: Any) -> bool:
    return can(user, Cap.EDIT_RISKS)


def _require(user: Any) -> None:
    if not can_edit(user):
        raise QuantError("You cannot change quantified scenarios.")


def _check(s: Scenario) -> None:
    try:
        engine.Range(s.freq_low, s.freq_mode, s.freq_high)
    except ValueError as exc:
        raise ValidationError({"freq_mode": str(exc)}) from exc
    try:
        engine.Range(s.loss_low, s.loss_mode, s.loss_high)
    except ValueError as exc:
        raise ValidationError({"loss_mode": str(exc)}) from exc
    if s.risk is not None and s.risk.organisation_id != s.organisation_id:
        raise QuantError("Unknown risk.")


@transaction.atomic
def create_scenario(*, user: Any, data: dict[str, Any]) -> Scenario:
    _require(user)
    org = current_organisation(user)
    s = Scenario(
        organisation=org,
        created_by=user,
        updated_by=user,
        **{k: v for k, v in data.items() if k in FIELDS},
    )
    _check(s)
    s.ref = next_ref(Scenario, org, "QS")
    s.full_clean(exclude=["organisation", "created_by", "updated_by"])
    s.save()
    record(Action.CREATE, s, actor=user, changes=_changes({}, s))
    return s


@transaction.atomic
def update_scenario(s: Scenario, *, user: Any, data: dict[str, Any]) -> Scenario:
    _require(user)
    before = snapshot(s)
    for key, value in data.items():
        if key in FIELDS:
            setattr(s, key, value)
    _check(s)
    s.updated_by = user
    s.full_clean(exclude=["organisation", "created_by", "updated_by"])
    s.save()
    changes = _changes(before, s)
    if changes:
        record(Action.UPDATE, s, actor=user, changes=changes)
    return s


@transaction.atomic
def add_treatment(s: Scenario, *, user: Any, data: dict[str, Any]) -> Treatment:
    _require(user)
    t = Treatment(scenario=s, **{k: v for k, v in data.items() if k in TREATMENT_FIELDS})
    if t.control is not None and t.control.organisation_id != s.organisation_id:
        raise QuantError("Unknown control.")
    t.full_clean(exclude=["scenario"])
    t.save()
    record(Action.UPDATE, s, actor=user, changes={"treatment_added": [None, t.name]})
    return t


@transaction.atomic
def remove_treatment(t: Treatment, *, user: Any) -> None:
    _require(user)
    s, name = t.scenario, t.name
    t.delete()
    record(Action.UPDATE, s, actor=user, changes={"treatment_removed": [name, None]})


# ----------------------------------------------------------------------------- simulation
def _seed(s: Scenario) -> int:
    return zlib.crc32(f"threatledger-quant-{s.pk}".encode())


def ranges(s: Scenario) -> tuple[engine.Range, engine.Range]:
    return (
        engine.Range(s.freq_low, s.freq_mode, s.freq_high),
        engine.Range(s.loss_low, s.loss_mode, s.loss_high),
    )


@dataclass
class Analysis:
    scenario: Scenario
    baseline: engine.Result
    options: list[engine.Comparison]
    points: list[float]

    @property
    def chart(self) -> dict[str, Any]:
        cur = self.scenario.currency
        datasets = [{"label": "Current", "data": self.baseline.curve(self.points)}]
        datasets += [{"label": c.name, "data": c.result.curve(self.points)} for c in self.options]
        return {"labels": [f"{cur} {p:,.0f}" for p in self.points], "datasets": datasets}


def analyse(s: Scenario, *, with_treatments: bool = True) -> Analysis:
    """Baseline and per-treatment results using common random numbers (same seed)."""
    freq, loss = ranges(s)
    seed = _seed(s)
    base = engine.simulate(freq, loss, iterations=s.iterations, seed=seed)
    options = []
    if with_treatments:
        for t in s.treatments.all():
            result = engine.simulate(
                freq.scaled(1 - t.frequency_reduction / 100),
                loss.scaled(1 - t.loss_reduction / 100),
                iterations=s.iterations,
                seed=seed,
            )
            options.append(engine.Comparison(t.name, t.annual_cost, result, base.ale))
    points = engine.curve_points([base] + [o.result for o in options])
    return Analysis(s, base, options, points)
