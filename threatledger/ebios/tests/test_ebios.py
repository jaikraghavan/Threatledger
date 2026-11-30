from __future__ import annotations

import io

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse

from threatledger.accounts.roles import Role
from threatledger.ebios import services
from threatledger.ebios.models import Stakeholder
from threatledger.risks.models import RiskControl, RiskTechnique
from threatledger.risks.tests.helpers import make_control, map_direct, technique

pytestmark = pytest.mark.django_db


@pytest.fixture
def rm(users):
    return users[Role.RISK_MANAGER]


@pytest.fixture
def study(rm):
    return services.create_study(user=rm, data={"name": "Payments platform", "scope": "Card flows"})


def _build(study, rm, org):
    value = services.add_item(study, "value", user=rm, data={"name": "Payment processing"}, m2m={})
    fe = services.add_item(
        study,
        "feared",
        user=rm,
        data={"value": value, "description": "Payments unavailable for 2 days", "gravity": 3},
        m2m={},
    )
    origin = services.add_item(
        study,
        "origin",
        user=rm,
        data={
            "source": "crime",
            "objective": "Extortion",
            "motivation": 4,
            "resources": 3,
            "activity": 3,
            "retained": True,
        },
        m2m={},
    )
    sh = services.add_item(
        study,
        "stakeholder",
        user=rm,
        data={"name": "MSP", "dependency": 4, "penetration": 3, "maturity": 2, "trust": 2},
        m2m={},
    )
    strat = services.add_item(
        study,
        "strategic",
        user=rm,
        data={"name": "Ransomware via MSP", "origin": origin, "attack_path": "MSP → admin"},
        m2m={"feared_events": [fe], "stakeholders": [sh]},
    )
    t1, t2 = technique("T1133"), technique("T1486")
    ctl = make_control(org, "CTL-MFA", status="implemented")
    map_direct(ctl, t1)
    op = services.add_item(
        study,
        "operational",
        user=rm,
        data={"name": "VPN credential reuse then encryption", "strategic": strat, "likelihood": 3},
        m2m={"techniques": [t1, t2]},
    )
    return value, fe, origin, sh, strat, op, ctl


def test_derived_values(study, rm, org):
    *_, origin, sh, strat, _op, _ctl = _build(study, rm, org)
    assert origin.pertinence == 3
    assert sh.threat_level == 3.0 and sh.zone == "danger"
    assert services.scenario_gravity(strat) == 3
    assert services.risk_level(3, 3) == (9, "high") and services.risk_level(1, 3) == (3, "low")
    (v,) = services.operational_views(study)
    assert (v.score, v.band, v.covered, v.gap) == (9, "high", 1, 1)
    progress = {n: done for n, _, done in services.progress(study)}
    assert progress == {1: True, 2: True, 3: True, 4: True, 5: False}


def test_rules(study, rm, users, org):
    with pytest.raises(services.EbiosError):
        services.create_study(user=users[Role.AUDITOR], data={"name": "x", "scope": "y"})
    other = services.create_study(user=rm, data={"name": "Other", "scope": "s"})
    value = services.add_item(other, "value", user=rm, data={"name": "V"}, m2m={})
    with pytest.raises(services.EbiosError, match="another study"):
        services.add_item(
            study,
            "feared",
            user=rm,
            data={"value": value, "description": "x", "gravity": 2},
            m2m={},
        )
    origin = services.add_item(
        study, "origin", user=rm, data={"source": "insider", "objective": "o"}, m2m={}
    )
    with pytest.raises(ValidationError, match="feared event"):
        services.add_item(
            study,
            "strategic",
            user=rm,
            data={"name": "s", "origin": origin, "attack_path": "p"},
            m2m={},
        )
    with pytest.raises(ValidationError):
        Stakeholder(study=study, name="x", dependency=5).full_clean()


def test_treatment_register_risk_and_completion(study, rm, org):
    *_, op, ctl = _build(study, rm, org)
    with pytest.raises(services.EbiosError, match="Finish"):
        services.set_completed(study, user=rm, completed=True)
    services.update_operational(
        op, user=rm, data={"treatment": "reduce", "residual_likelihood": 1}, measures=[ctl]
    )
    (v,) = services.operational_views(study)
    assert (v.residual_score, v.residual_band) == (3, "low")
    risk = services.create_register_risk(op, user=rm)
    assert (risk.inherent_likelihood, risk.inherent_impact) == (4, 4)  # 3/4 → 4/5 on a 5×5
    assert (risk.residual_likelihood, risk.residual_impact) == (1, 4)
    assert RiskTechnique.objects.filter(risk=risk).count() == 2
    assert RiskControl.objects.filter(risk=risk, control=ctl).exists()
    with pytest.raises(services.EbiosError, match="already"):
        services.create_register_risk(op, user=rm)
    services.set_completed(study, user=rm, completed=True)
    with pytest.raises(services.EbiosError):
        services.add_item(study, "value", user=rm, data={"name": "late"}, m2m={})
    services.set_completed(study, user=rm, completed=False)
    with pytest.raises(services.EbiosError, match="scenarios that use it"):
        services.remove_item(study, "origin", op.strategic.origin_id, user=rm)


def test_views_and_export(client_for, rm, org):
    from openpyxl import load_workbook

    c = client_for(Role.RISK_MANAGER)
    c.post(reverse("ebios:create"), {"name": "Logistics", "scope": "Warehouses"})
    study = services.visible_studies(rm).get(name="Logistics")
    c.post(reverse("ebios:add", args=[study.ref, "value"]), {"value-name": "Dispatch"})
    value = study.values.get()
    c.post(
        reverse("ebios:add", args=[study.ref, "feared"]),
        {"feared-value": value.pk, "feared-description": "Stopped", "feared-gravity": "4"},
    )
    bad = c.post(
        reverse("ebios:add", args=[study.ref, "feared"]), {"feared-description": ""}, follow=True
    )
    assert b"value" in bad.content
    _, _, _, _, _, op, _ = _build(study, rm, org)
    page = client_for(Role.VIEWER).get(reverse("ebios:detail", args=[study.ref]))
    assert page.status_code == 200 and b"Workshop 3" in page.content and b"danger" in page.content
    detail = c.get(reverse("ebios:operational", args=[study.ref, op.pk]))
    assert b"Create a risk in the register" in detail.content
    c.post(
        reverse("ebios:operational", args=[study.ref, op.pk]),
        {"likelihood": "2", "treatment": "accept"},
    )
    op.refresh_from_db()
    assert op.treatment == "accept" and op.likelihood == 2
    c.post(reverse("ebios:operational", args=[study.ref, op.pk]), {"action": "register"})
    op.refresh_from_db()
    assert op.risk is not None
    x = client_for(Role.AUDITOR).get(reverse("ebios:export", args=[study.ref]))
    wb = load_workbook(io.BytesIO(x.content))
    assert "W4 Operational scenarios" in wb.sheetnames
    assert list(wb["W5 Treatment"].values)[1][5] == op.risk.ref
    assert (
        client_for(Role.VIEWER)
        .post(reverse("ebios:operational", args=[study.ref, op.pk]), {"treatment": "avoid"})
        .status_code
        == 403
    )
    c.post(reverse("ebios:remove", args=[study.ref, "value", value.pk]))
    assert not study.values.filter(pk=value.pk).exists()
