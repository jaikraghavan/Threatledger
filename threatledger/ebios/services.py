"""EBIOS RM rules. Writes are audited; levels and coverage are derived on read."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import QuerySet
from django.utils import timezone

from threatledger.accounts.permissions import can, current_organisation
from threatledger.accounts.roles import Cap
from threatledger.audit.models import Action
from threatledger.audit.services import record
from threatledger.core.refs import next_ref

from .models import (
    BusinessValue,
    FearedEvent,
    OperationalScenario,
    RiskOrigin,
    Stakeholder,
    StrategicScenario,
    Study,
)


class EbiosError(ValueError):
    """A business rule was violated (shown to the user)."""


def visible_studies(user: Any) -> QuerySet[Study]:
    org = current_organisation(user)
    if org is None or not can(user, Cap.VIEW_RISKS):
        return Study.objects.none()
    return Study.objects.filter(organisation=org)


def can_edit(user: Any, study: Study | None = None) -> bool:
    return can(user, Cap.EDIT_RISKS) and (study is None or study.completed_at is None)


def _require(user: Any, study: Study | None = None) -> None:
    if not can_edit(user, study):
        raise EbiosError("You cannot change this study.")


# ----------------------------------------------------------------------------- derived
def risk_level(gravity: int, likelihood: int) -> tuple[int, str]:
    """Gravity × likelihood on 1–4 scales → (score 1–16, band)."""
    score = gravity * likelihood
    band = (
        "low" if score <= 3 else "moderate" if score <= 6 else "high" if score <= 9 else "critical"
    )
    return score, band


def scenario_gravity(s: StrategicScenario) -> int:
    return max((fe.gravity for fe in s.feared_events.all()), default=1)


@dataclass
class OperationalView:
    scenario: OperationalScenario
    gravity: int
    score: int
    band: str
    residual_score: int | None
    residual_band: str | None
    covered: int
    partial: int
    gap: int

    @property
    def techniques_total(self) -> int:
        return self.covered + self.partial + self.gap


def operational_views(study: Study) -> list[OperationalView]:
    from threatledger.coverage.engine import Coverage
    from threatledger.coverage.selectors import coverage_for

    ops = list(
        study.operational.select_related("strategic", "risk").prefetch_related(
            "techniques", "measures", "strategic__feared_events"
        )
    )
    all_ids = {t.pk for op in ops for t in op.techniques.all()}
    cov = coverage_for(all_ids, study.organisation_id) if all_ids else {}
    out = []
    for op in ops:
        g = scenario_gravity(op.strategic)
        score, band = risk_level(g, op.likelihood)
        r_score = r_band = None
        if op.residual_likelihood:
            r_score, r_band = risk_level(op.residual_gravity or g, op.residual_likelihood)
        statuses = [cov[t.pk].status for t in op.techniques.all() if t.pk in cov]
        out.append(
            OperationalView(
                op,
                g,
                score,
                band,
                r_score,
                r_band,
                sum(s == Coverage.COVERED for s in statuses),
                sum(s == Coverage.PARTIAL for s in statuses),
                sum(s == Coverage.GAP for s in statuses),
            )
        )
    return sorted(out, key=lambda v: (-v.score, v.scenario.pk))


def progress(study: Study) -> list[tuple[int, str, bool]]:
    ops = list(study.operational.all())
    return [
        (1, "Scope and security baseline", study.values.exists() and study.feared_events.exists()),
        (2, "Risk origins", study.origins.filter(retained=True).exists()),
        (3, "Strategic scenarios", study.strategic.exists()),
        (4, "Operational scenarios", bool(ops) and all(op.techniques.exists() for op in ops)),
        (5, "Risk treatment", bool(ops) and all(op.treatment for op in ops)),
    ]


# ----------------------------------------------------------------------------- writes
@transaction.atomic
def create_study(*, user: Any, data: dict[str, Any], baseline: Any = ()) -> Study:
    _require(user)
    org = current_organisation(user)
    study = Study(
        organisation=org,
        created_by=user,
        updated_by=user,
        **{k: v for k, v in data.items() if k in ("name", "scope", "owner", "baseline_gaps")},
    )
    study.ref = next_ref(Study, org, "EB")
    study.full_clean(exclude=["organisation", "created_by", "updated_by"])
    study.save()
    study.baseline_frameworks.set(list(baseline))
    record(Action.CREATE, study, actor=user, changes={"name": [None, study.name]})
    return study


@transaction.atomic
def update_study(study: Study, *, user: Any, data: dict[str, Any], baseline: Any = None) -> Study:
    _require(user, study)
    for key in ("name", "scope", "owner", "baseline_gaps"):
        if key in data:
            setattr(study, key, data[key])
    study.updated_by = user
    study.full_clean(exclude=["organisation", "created_by", "updated_by"])
    study.save()
    if baseline is not None:
        study.baseline_frameworks.set(list(baseline))
    record(Action.UPDATE, study, actor=user, changes={"edited": [None, sorted(data)]})
    return study


@transaction.atomic
def set_completed(study: Study, *, user: Any, completed: bool) -> Study:
    if not can(user, Cap.EDIT_RISKS):
        raise EbiosError("You cannot change this study.")
    if completed and not all(done for _, _, done in progress(study)):
        raise EbiosError("Finish all five workshops before closing the study.")
    study.completed_at = timezone.now() if completed else None
    study.save(update_fields=["completed_at", "updated_at"])
    record(Action.UPDATE, study, actor=user, changes={"completed": [not completed, completed]})
    return study


KINDS: dict[str, Any] = {
    "value": BusinessValue,
    "feared": FearedEvent,
    "origin": RiskOrigin,
    "stakeholder": Stakeholder,
    "strategic": StrategicScenario,
    "operational": OperationalScenario,
}


def _same_study(study: Study, objs: Any, label: str) -> None:
    for o in objs:
        if o is not None and getattr(o, "study_id", study.pk) != study.pk:
            raise EbiosError(f"That {label} belongs to another study.")


def _same_org(study: Study, objs: Any) -> None:
    for o in objs:
        org_id = getattr(o, "organisation_id", None)
        if o is not None and org_id is not None and org_id != study.organisation_id:
            raise EbiosError("Unknown linked record.")


@transaction.atomic
def add_item(
    study: Study, kind: str, *, user: Any, data: dict[str, Any], m2m: dict[str, Any]
) -> Any:
    _require(user, study)
    model = KINDS.get(kind)
    if model is None:
        raise EbiosError("Unknown item.")
    _same_study(study, [data.get("value"), data.get("origin"), data.get("strategic")], "item")
    _same_study(study, [x for v in m2m.values() for x in v], "item")
    _same_org(study, [data.get("process"), data.get("entity")])
    _same_org(study, [x for v in m2m.values() for x in v])
    item = model(study=study, **data)
    item.full_clean(exclude=["study"])
    item.save()
    for name, objs in m2m.items():
        getattr(item, name).set(list(objs))
    if kind == "strategic" and not item.feared_events.exists():
        raise ValidationError({"feared_events": "Link at least one feared event."})
    record(Action.UPDATE, study, actor=user, changes={f"{kind}_added": [None, str(item)]})
    return item


@transaction.atomic
def remove_item(study: Study, kind: str, pk: int, *, user: Any) -> None:
    _require(user, study)
    model = KINDS.get(kind)
    if model is None:
        raise EbiosError("Unknown item.")
    item = model.objects.filter(study=study, pk=pk).first()
    if item is None:
        raise EbiosError("Not found.")
    label = str(item)
    try:
        item.delete()
    except Exception as exc:  # ProtectedError: e.g. an origin still used by a scenario
        raise EbiosError("Remove the scenarios that use it first.") from exc
    record(Action.UPDATE, study, actor=user, changes={f"{kind}_removed": [label, None]})


TREATMENT_FIELDS = ("likelihood", "treatment", "residual_likelihood", "residual_gravity")


@transaction.atomic
def update_operational(
    op: OperationalScenario, *, user: Any, data: dict[str, Any], measures: Any = None
) -> OperationalScenario:
    _require(user, op.study)
    before = {k: getattr(op, k) for k in TREATMENT_FIELDS}
    for key in TREATMENT_FIELDS:
        if key in data:
            setattr(op, key, data[key])
    op.full_clean(exclude=["study", "strategic"])
    op.save()
    if measures is not None:
        _same_org(op.study, measures)
        op.measures.set(list(measures))
    after = {k: getattr(op, k) for k in TREATMENT_FIELDS}
    changes = {k: [before[k], after[k]] for k in TREATMENT_FIELDS if before[k] != after[k]}
    record(Action.UPDATE, op.study, actor=user, changes={"operational": [None, op.name], **changes})
    return op


def _scale(value: int, size: int) -> int:
    """Map a 1–4 EBIOS level onto the organisation's 1–size risk matrix."""
    return max(1, min(size, round(1 + (value - 1) * (size - 1) / 3)))


@transaction.atomic
def create_register_risk(op: OperationalScenario, *, user: Any) -> Any:
    """Turn an operational scenario into a risk in the register (techniques and measures linked)."""
    from threatledger.risks import services as risk_services
    from threatledger.risks.models import RiskMatrix

    _require(user, op.study)
    if op.risk_id is not None:
        raise EbiosError("This scenario is already in the risk register.")
    size = RiskMatrix.for_org(op.study.organisation).size
    gravity = scenario_gravity(op.strategic)
    res_l = op.residual_likelihood or op.likelihood
    res_g = op.residual_gravity or gravity
    risk = risk_services.create_risk(
        user=user,
        data={
            "title": op.name[:200],
            "scenario": (
                f"{op.strategic.origin}: {op.strategic.attack_path}\n\n{op.description}"
            ).strip(),
            "inherent_likelihood": _scale(op.likelihood, size),
            "inherent_impact": _scale(gravity, size),
            "residual_likelihood": _scale(res_l, size),
            "residual_impact": _scale(res_g, size),
        },
        reason=f"From EBIOS RM study {op.study.ref}",
    )
    for t in op.techniques.all():
        if t.is_active:
            risk_services.link_technique(risk, t, user=user, rationale=f"EBIOS {op.study.ref}")
    for c in op.measures.all():
        if c.archived_at is None:
            risk_services.link_control(risk, c, user=user)
    op.risk = risk
    op.save(update_fields=["risk"])
    record(Action.UPDATE, op.study, actor=user, changes={"register_risk": [None, risk.ref]})
    return risk
