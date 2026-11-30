"""BIA rules. Writes are audited; analysis is derived (``analysis.py``)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Prefetch, Q, QuerySet

from threatledger.accounts.permissions import business_unit_scope, can, current_organisation
from threatledger.accounts.roles import Cap
from threatledger.audit.models import Action
from threatledger.audit.services import diff, record, snapshot
from threatledger.core.refs import next_ref
from threatledger.vendors.models import Contract, Entity

from . import analysis
from .models import HORIZON_HOURS, IMPACT_CATEGORIES, BusinessProcess, Impact


class ResilienceError(ValueError):
    """A business rule was violated (shown to the user)."""


NOISE = ("updated_at", "created_at", "updated_by", "created_by")
FIELDS = (
    "name",
    "description",
    "owner",
    "business_unit",
    "status",
    "mtpd_hours",
    "rto_hours",
    "rpo_hours",
    "mbco",
    "peak_periods",
    "workaround",
    "recovery_strategy",
    "last_exercised_on",
    "last_exercise_result",
)
LINKS = ("assets", "vendors", "depends_on", "recovery_controls")


def _changes(before: dict[str, Any], obj: Any) -> dict[str, Any]:
    changes = diff(before, snapshot(obj))
    for noise in NOISE:
        changes.pop(noise, None)
    return changes


def visible_processes(user: Any) -> QuerySet[BusinessProcess]:
    org = current_organisation(user)
    if org is None or not can(user, Cap.VIEW_RESILIENCE):
        return BusinessProcess.objects.none()
    qs = BusinessProcess.objects.filter(organisation=org)
    scope = business_unit_scope(user)
    if scope is not None:
        qs = qs.filter(Q(business_unit__isnull=True) | Q(business_unit_id__in=scope))
    return qs


def _require(user: Any) -> None:
    if not can(user, Cap.MANAGE_RESILIENCE):
        raise ResilienceError("You cannot change the business impact analysis.")


def _reaches(start: BusinessProcess, target_id: int) -> bool:
    """Is ``target_id`` reachable from ``start`` through depends_on? (cycle check)"""
    seen, stack = set(), [start.pk]
    edges: dict[int, list[int]] = defaultdict(list)
    for src, dst in BusinessProcess.depends_on.through.objects.filter(
        from_businessprocess__organisation_id=start.organisation_id
    ).values_list("from_businessprocess_id", "to_businessprocess_id"):
        edges[src].append(dst)
    while stack:
        pk = stack.pop()
        if pk == target_id:
            return True
        if pk in seen:
            continue
        seen.add(pk)
        stack.extend(edges.get(pk, []))
    return False


def _set_links(p: BusinessProcess, links: dict[str, Any]) -> dict[str, Any]:
    changes = {}
    for name in LINKS:
        if name not in links:
            continue
        objs = list(links[name])
        if any(o.organisation_id != p.organisation_id for o in objs):
            raise ResilienceError(f"Unknown {name.replace('_', ' ')}.")
        if name == "depends_on":
            if any(o.pk == p.pk for o in objs):
                raise ValidationError({"depends_on": "A process cannot depend on itself."})
            for o in objs:
                if _reaches(o, p.pk):
                    raise ValidationError(
                        {"depends_on": f"{o.ref} already depends on this process (circular)."}
                    )
        manager = getattr(p, name)
        before = sorted(str(o) for o in manager.all())
        manager.set(objs)
        after = sorted(str(o) for o in objs)
        if before != after:
            changes[name] = [before, after]
    return changes


def _check_scope(user: Any, p: BusinessProcess) -> None:
    scope = business_unit_scope(user)
    if p.business_unit_id is not None and scope is not None and p.business_unit_id not in scope:
        raise ResilienceError("This business unit is outside your scope.")


@transaction.atomic
def create_process(
    *, user: Any, data: dict[str, Any], links: dict[str, Any] | None = None
) -> BusinessProcess:
    _require(user)
    org = current_organisation(user)
    p = BusinessProcess(
        organisation=org,
        created_by=user,
        updated_by=user,
        **{k: v for k, v in data.items() if k in FIELDS},
    )
    _check_scope(user, p)
    p.ref = next_ref(BusinessProcess, org, "BP")
    p.full_clean(exclude=["organisation", "created_by", "updated_by"])
    p.save()
    changes = _changes({}, p)
    changes.update(_set_links(p, links or {}))
    record(Action.CREATE, p, actor=user, changes=changes)
    return p


@transaction.atomic
def update_process(
    p: BusinessProcess, *, user: Any, data: dict[str, Any], links: dict[str, Any] | None = None
) -> BusinessProcess:
    _require(user)
    before = snapshot(p)
    for key, value in data.items():
        if key in FIELDS:
            setattr(p, key, value)
    _check_scope(user, p)
    p.updated_by = user
    p.full_clean(exclude=["organisation", "created_by", "updated_by"])
    p.save()
    changes = _changes(before, p)
    changes.update(_set_links(p, links or {}))
    if changes:
        record(Action.UPDATE, p, actor=user, changes=changes)
    return p


@transaction.atomic
def set_impacts(p: BusinessProcess, *, user: Any, grid: dict[tuple[str, str], int]) -> int:
    """Replace the impact grid; ratings must not decrease as time goes on."""
    _require(user)
    cats = {c for c, _ in IMPACT_CATEGORIES}
    for (cat, horizon), level in grid.items():
        if cat not in cats or horizon not in HORIZON_HOURS or not 0 <= int(level) <= 5:
            raise ResilienceError("Unknown impact category, horizon or level.")
    order = sorted(HORIZON_HOURS, key=HORIZON_HOURS.__getitem__)
    filled: dict[tuple[str, str], int] = {}
    for cat in cats:
        running = 0
        for h in order:
            if (cat, h) in grid:
                level = int(grid[(cat, h)])
                if level < running:
                    name = dict(IMPACT_CATEGORIES)[cat]
                    raise ResilienceError(
                        f"{name} impact cannot get smaller as an outage lasts longer."
                    )
                running = level
            filled[(cat, h)] = running  # an unrated later horizon is at least as bad
    grid = filled
    before = {(i.category, i.horizon): i.level for i in p.impacts.all()}
    p.impacts.all().delete()
    Impact.objects.bulk_create(
        Impact(process=p, category=c, horizon=h, level=int(level))
        for (c, h), level in grid.items()
        if int(level) > 0
    )
    after = {k: int(v) for k, v in grid.items() if int(v) > 0}
    if before != after:
        record(
            Action.UPDATE,
            p,
            actor=user,
            changes={
                "impacts": [
                    {f"{c}@{h}": v for (c, h), v in sorted(before.items())},
                    {f"{c}@{h}": v for (c, h), v in sorted(after.items())},
                ]
            },
        )
    return len(after)


# ----------------------------------------------------------------------------- analysis
def analyse(processes: list[BusinessProcess]) -> list[analysis.Analysis]:
    """Derived results for many processes in a fixed number of queries."""
    if not processes:
        return []
    ids = [p.pk for p in processes]
    loaded = {
        p.pk: p
        for p in BusinessProcess.objects.filter(pk__in=ids).prefetch_related(
            "assets",
            "recovery_controls",
            Prefetch(
                "vendors",
                queryset=Entity.objects.prefetch_related(
                    Prefetch("contracts", queryset=Contract.objects.all())
                ),
            ),
            Prefetch("depends_on", queryset=BusinessProcess.objects.all()),
            "impacts",
        )
    }
    out = []
    for p in processes:
        full = loaded[p.pk]
        grid = {(i.category, i.horizon): i.level for i in full.impacts.all()}
        out.append(analysis.analyse(full, grid, list(full.depends_on.all())))
    return out
