from __future__ import annotations

from datetime import date, timedelta

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from threatledger.accounts.roles import Role
from threatledger.audit.models import AuditEvent
from threatledger.resilience import analysis, services
from threatledger.resilience.models import BusinessProcess
from threatledger.risks.models import Asset
from threatledger.risks.tests.helpers import make_control
from threatledger.vendors import services as vendor_services

pytestmark = pytest.mark.django_db


@pytest.fixture
def rm(users):
    return users[Role.RISK_MANAGER]


def _bp(user, links=None, **data):
    return services.create_process(
        user=user, data={"name": "Order fulfilment", **data}, links=links or {}
    )


def _gaps(p):
    (a,) = services.analyse([p])
    return a, [g.text for g in a.gaps]


# ----------------------------------------------------------------------------- pure rules
def test_suggested_mtpd_and_tier():
    assert analysis.suggested_mtpd({}) is None
    grid = {("financial", "24h"): 3, ("financial", "72h"): 4, ("customer", "1w"): 5}
    assert analysis.suggested_mtpd(grid) == 72
    assert analysis.suggested_mtpd({("safety", "4h"): 5}) == 4
    assert analysis.tier(4) == ("critical", "Critical (≤ 4 h)")
    assert analysis.tier(24)[0] == "high" and analysis.tier(72)[0] == "medium"
    assert analysis.tier(168)[0] == "low" and analysis.tier(None)[0] == "unrated"


# ----------------------------------------------------------------------------- services
def test_create_validates_targets_and_permissions(rm, users):
    p = _bp(rm, mtpd_hours=24, rto_hours=8, rpo_hours=1)
    assert p.ref == "BP-0001"
    with pytest.raises(ValidationError):
        _bp(rm, mtpd_hours=4, rto_hours=8)  # RTO beyond MTPD
    for role in (Role.AUDITOR, Role.CONTROL_OWNER, Role.VIEWER):
        with pytest.raises(services.ResilienceError):
            _bp(users[role])


def test_impacts_must_not_decrease_and_are_audited(rm):
    p = _bp(rm)
    with pytest.raises(services.ResilienceError, match="smaller"):
        services.set_impacts(p, user=rm, grid={("financial", "4h"): 3, ("financial", "24h"): 2})
    with pytest.raises(services.ResilienceError):
        services.set_impacts(p, user=rm, grid={("weather", "4h"): 3})
    n = services.set_impacts(
        p, user=rm, grid={("financial", "24h"): 2, ("financial", "72h"): 4, ("customer", "72h"): 3}
    )
    assert n == 7  # later horizons carry the rating forward
    a, _ = _gaps(p)
    assert a.suggested == 72 and a.tier_key == "medium"  # no agreed MTPD: suggestion drives tier
    assert AuditEvent.objects.filter(object_type="resilience.businessprocess").count() == 2


def test_dependency_cycles_are_refused(rm):
    a = _bp(rm, name="A")
    b = _bp(rm, name="B", links={"depends_on": [a]})
    with pytest.raises(ValidationError, match="circular"):
        services.update_process(a, user=rm, data={}, links={"depends_on": [b]})
    with pytest.raises(ValidationError, match="itself"):
        services.update_process(a, user=rm, data={}, links={"depends_on": [a]})


def test_gap_analysis(org, rm):
    vendor = vendor_services.create_entity(
        user=rm, data={"name": "SoleCo", "substitutability": "not", "exit_plan": False}
    )
    weak_asset = Asset.objects.create(
        organisation=org, name="WMS", kind="application", criticality=3
    )
    upstream = _bp(rm, name="Payments", rto_hours=48, mtpd_hours=72)
    backup = make_control(org, "CTL-BKP", status="planned")
    p = _bp(
        rm,
        mtpd_hours=24,
        rto_hours=4,
        rpo_hours=1,
        links={
            "depends_on": [upstream],
            "assets": [weak_asset],
            "vendors": [vendor],
            "recovery_controls": [backup],
        },
    )
    services.set_impacts(p, user=rm, grid={("operational", "4h"): 4})
    a, gaps = _gaps(p)
    assert a.tier_key == "high" and a.suggested == 4
    joined = " | ".join(gaps)
    assert "longer than the impact assessment supports (4 h)" in joined
    assert "recovers in 48 h; this process needs 4 h" in joined
    assert "criticality 3, below what a high process needs (4)" in joined
    assert "Single point of failure: SoleCo" in joined and "No exit plan for SoleCo" in joined
    assert "No current contract with SoleCo" in joined
    assert "None of the linked recovery controls is implemented" in joined
    assert "never been exercised" in joined

    # fix everything
    services.update_process(upstream, user=rm, data={"rto_hours": 2})
    weak_asset.criticality = 5
    weak_asset.save()
    vendor_services.update_entity(
        vendor, user=rm, data={"substitutability": "hard", "exit_plan": True}
    )
    vendor_services.create_contract(
        vendor,
        user=rm,
        data={"title": "MSA", "start_date": date(2026, 1, 1), "end_date": date(2030, 1, 1)},
    )
    backup.status, backup.last_tested_at = "implemented", timezone.localdate()
    backup.save()
    services.update_process(
        p,
        user=rm,
        data={
            "mtpd_hours": 4,
            "last_exercised_on": timezone.localdate() - timedelta(days=30),
            "last_exercise_result": "passed",
        },
    )
    a, gaps = _gaps(BusinessProcess.objects.get(pk=p.pk))
    assert a.tier_key == "critical" and gaps == [], gaps


def test_low_tier_processes_skip_dependency_checks(rm):
    p = _bp(rm, mtpd_hours=500, rto_hours=200)
    services.set_impacts(p, user=rm, grid={("financial", "1m"): 2})
    a, gaps = _gaps(p)
    assert a.tier_key == "low" and gaps == []


def test_old_or_failed_exercise(rm):
    p = _bp(rm, mtpd_hours=24, rto_hours=8, last_exercised_on=date(2020, 1, 1))
    assert any("over a year ago" in g for g in _gaps(p)[1])
    services.update_process(
        p,
        user=rm,
        data={"last_exercised_on": timezone.localdate(), "last_exercise_result": "failed"},
    )
    assert any("did not meet" in g for g in _gaps(p)[1])


# ----------------------------------------------------------------------------- views
def test_views(client_for, rm):
    c = client_for(Role.RISK_MANAGER)
    r = c.post(
        reverse("resilience:create"),
        {"name": "Customer support", "status": "active", "mtpd_hours": 72, "rto_hours": 24},
    )
    p = BusinessProcess.objects.get(name="Customer support")
    assert r.status_code == 302
    assert c.get(reverse("resilience:impacts", args=[p.ref])).status_code == 200
    c.post(
        reverse("resilience:impacts", args=[p.ref]),
        {"customer__24h": "3", "customer__72h": "4", "customer__1w": "5", "customer__1m": "5"},
    )
    assert p.impacts.count() == 4
    bad = c.post(
        reverse("resilience:impacts", args=[p.ref]),
        {"customer__4h": "4", "customer__24h": "1"},
        follow=True,
    )
    assert b"cannot get smaller" in bad.content and p.impacts.count() == 4
    page = client_for(Role.AUDITOR).get(reverse("resilience:detail", args=[p.ref]))
    assert page.status_code == 200 and b"impacts suggest 72 h" in page.content
    listing = client_for(Role.AUDITOR).get(reverse("resilience:list"), {"tier": "medium"})
    assert [a.process for a in listing.context["results"]] == [p]
    assert client_for(Role.VIEWER).get(reverse("resilience:list")).status_code == 403
    assert client_for(Role.AUDITOR).get(reverse("resilience:create")).status_code == 403
