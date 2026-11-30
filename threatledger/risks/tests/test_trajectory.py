from __future__ import annotations

from datetime import date, timedelta

import pytest
from django.urls import reverse

from threatledger.accounts.roles import Role
from threatledger.risks import services
from threatledger.risks.tests.helpers import make_risk
from threatledger.risks.trajectory import compute

TODAY = date(2026, 6, 1)


def test_insufficient_history():
    t = compute([], current=12, today=TODAY, target=None, max_score=25)
    assert t.trend == "insufficient" and t.projected is None
    assert t.horizon == TODAY + timedelta(days=90)


def test_improving_projection_clamped_and_target_date():
    changes = [(TODAY - timedelta(days=90), 20), (TODAY - timedelta(days=30), 12)]
    t = compute(changes, current=8, today=TODAY, target=TODAY + timedelta(days=365), max_score=25)
    assert t.trend == "improving" and t.slope_30d is not None and t.slope_30d < 0
    assert t.projected == 1.0  # clamped to the scale minimum
    assert t.horizon == TODAY + timedelta(days=365)


def test_worsening_and_stable():
    up = compute(
        [(TODAY - timedelta(days=60), 4)], current=12, today=TODAY, target=None, max_score=25
    )
    assert up.trend == "worsening" and up.projected == 24.0
    flat = compute(
        [(TODAY - timedelta(days=200), 9)], current=9, today=TODAY, target=None, max_score=25
    )
    assert flat.trend == "stable" and flat.projected == 9.0


def test_old_history_ignored():
    t = compute(
        [(TODAY - timedelta(days=800), 25)], current=9, today=TODAY, target=None, max_score=25
    )
    assert t.trend == "insufficient"


@pytest.mark.django_db
def test_risk_page_shows_trajectory(client_for, users):
    rm = users[Role.RISK_MANAGER]
    risk = make_risk(rm)
    services.update_risk(risk, user=rm, data={"residual_likelihood": 1}, reason="MFA rolled out")
    page = client_for(Role.VIEWER).get(reverse("risks:detail", args=[risk.ref]))
    assert page.context["trajectory"] is not None
    assert (
        "Residual projection" not in str(page.context["score_series"])
        or page.context["trajectory"].projected is not None
    )
