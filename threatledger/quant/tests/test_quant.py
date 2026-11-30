from __future__ import annotations

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse

from threatledger.accounts.roles import Role
from threatledger.audit.models import AuditEvent
from threatledger.quant import services
from threatledger.quant.models import Scenario
from threatledger.risks.tests.helpers import make_control, make_risk

pytestmark = pytest.mark.django_db
DATA = {
    "name": "Ransomware",
    "freq_low": 0.1,
    "freq_mode": 0.3,
    "freq_high": 1,
    "loss_low": 100_000,
    "loss_mode": 500_000,
    "loss_high": 3_000_000,
    "iterations": 2000,
}


@pytest.fixture
def rm(users):
    return users[Role.RISK_MANAGER]


def test_create_validates_ranges_and_permissions(rm, users):
    s = services.create_scenario(user=rm, data={**DATA, "risk": make_risk(rm)})
    assert s.ref == "QS-0001"
    with pytest.raises(ValidationError):
        services.create_scenario(user=rm, data={**DATA, "freq_mode": 5})
    with pytest.raises(ValidationError):
        services.create_scenario(user=rm, data={**DATA, "loss_low": -1})
    for role in (Role.AUDITOR, Role.CONTROL_OWNER, Role.VIEWER):
        with pytest.raises(services.QuantError):
            services.create_scenario(user=users[role], data=DATA)


def test_analysis_is_deterministic_and_treatments_reduce_loss(org, rm):
    s = services.create_scenario(user=rm, data=DATA)
    services.add_treatment(
        s,
        user=rm,
        data={
            "name": "Immutable backups",
            "annual_cost": 20_000,
            "loss_reduction": 60,
            "control": make_control(org, "CTL-BKP"),
        },
    )
    services.add_treatment(s, user=rm, data={"name": "Do nothing", "annual_cost": 0})
    a, b = services.analyse(s), services.analyse(s)
    assert a.baseline.losses == b.baseline.losses
    backups, nothing = a.options
    assert backups.result.ale < a.baseline.ale and backups.ale_reduction > 0
    assert nothing.result.ale == pytest.approx(a.baseline.ale)  # common random numbers
    assert nothing.rosi is None and backups.rosi is not None
    chart = a.chart
    assert [d["label"] for d in chart["datasets"]] == ["Current", "Immutable backups", "Do nothing"]
    assert len(chart["labels"]) == len(chart["datasets"][0]["data"])
    assert AuditEvent.objects.filter(object_type="quant.scenario").count() == 3


def test_treatment_bounds(rm):
    s = services.create_scenario(user=rm, data=DATA)
    with pytest.raises(ValidationError):
        services.add_treatment(s, user=rm, data={"name": "x", "frequency_reduction": 120})


def test_views(client_for, rm):
    c = client_for(Role.RISK_MANAGER)
    preset = c.post(reverse("quant:create"), {"preset": "bec", "apply": "1"})
    form = preset.context["form"]
    assert preset.status_code == 200 and float(form.initial["freq_mode"]) == 1.5
    r = c.post(
        reverse("quant:create"),
        {**{k: str(v) for k, v in DATA.items()}, "currency": "EUR"},
    )
    s = Scenario.objects.get()
    assert r.status_code == 302
    c.post(
        reverse("quant:treatment_add", args=[s.ref]),
        {
            "t-name": "EDR",
            "t-annual_cost": "50000",
            "t-frequency_reduction": "40",
            "t-loss_reduction": "0",
        },
    )
    page = client_for(Role.VIEWER).get(reverse("quant:detail", args=[s.ref]))
    assert (
        page.status_code == 200
        and b"Loss exceedance curve" in page.content
        and b"EDR" in page.content
    )
    listing = client_for(Role.VIEWER).get(reverse("quant:list"))
    assert b"Expected annual loss" in listing.content
    t = s.treatments.get()
    c.post(reverse("quant:treatment_remove", args=[s.ref, t.pk]))
    assert not s.treatments.exists()
    assert client_for(Role.VIEWER).get(reverse("quant:create")).status_code == 403
