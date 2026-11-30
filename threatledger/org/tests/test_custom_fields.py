"""Organisation-defined custom fields: definitions, forms, detail pages, export, audit."""

from __future__ import annotations

import csv
import io

import pytest
from django.urls import reverse

from threatledger.accounts.roles import Role
from threatledger.audit.models import Action, AuditEvent
from threatledger.controls.models import Control
from threatledger.org.customfields import safe_href, values_for
from threatledger.org.models import CustomField
from threatledger.risks.models import Risk, RiskStatus, Treatment
from threatledger.risks.tests.helpers import make_control, make_risk


def _field(org, target="risk", key="cost_centre", kind="text", **kw) -> CustomField:
    return CustomField.objects.create(
        organisation=org,
        target=target,
        key=key,
        label=kw.pop("label", key.title()),
        kind=kind,
        **kw,
    )


def test_settings_pages_are_admin_only(client_for):
    assert client_for(Role.ADMIN).get(reverse("org:custom_fields")).status_code == 200
    assert client_for(Role.RISK_MANAGER).get(reverse("org:custom_fields")).status_code == 403


def test_create_definition_via_page(client_for, org):
    c = client_for(Role.ADMIN)
    resp = c.post(
        reverse("org:custom_field_create"),
        {
            "target": "risk",
            "key": "region",
            "label": "Region",
            "kind": "choice",
            "choices_text": "EMEA\nAPAC\n\nEMEA\n",
            "order": "1",
            "active": "on",
        },
    )
    assert resp.status_code == 302
    f = CustomField.objects.get(key="region")
    assert f.choices == ["EMEA", "APAC"]
    assert AuditEvent.objects.filter(action=Action.CREATE, object_type="org.customfield").exists()
    # Duplicate key for the same target is refused; same key on another target is fine.
    dup = c.post(
        reverse("org:custom_field_create"),
        {"target": "risk", "key": "region", "label": "R2", "kind": "text", "order": "0"},
    )
    assert dup.status_code == 200 and "already used" in dup.content.decode()
    ok = c.post(
        reverse("org:custom_field_create"),
        {"target": "control", "key": "region", "label": "R", "kind": "text", "order": "0"},
    )
    assert ok.status_code == 302


def test_choice_field_needs_choices(client_for):
    resp = client_for(Role.ADMIN).post(
        reverse("org:custom_field_create"),
        {"target": "risk", "key": "x", "label": "X", "kind": "choice", "order": "0"},
    )
    assert "at least one choice" in resp.content.decode()


def test_key_and_target_are_fixed_after_creation(client_for, org):
    f = _field(org)
    resp = client_for(Role.ADMIN).post(
        reverse("org:custom_field_edit", args=[f.pk]),
        {
            "target": "control",
            "key": "hacked",
            "label": "Cost centre",
            "kind": "text",
            "order": 0,
            "active": "on",
        },
    )
    assert resp.status_code == 302, resp.context["form"].errors
    f.refresh_from_db()
    assert (f.target, f.key, f.label) == ("risk", "cost_centre", "Cost centre")


def _risk_post(risk: Risk, **extra) -> dict:
    data = {
        "title": risk.title,
        "scenario": risk.scenario,
        "category": risk.category,
        "owner": risk.owner_id,
        "inherent_likelihood": 3,
        "inherent_impact": 3,
        "residual_likelihood": 2,
        "residual_impact": 2,
        "treatment": risk.treatment,
        "status": risk.status,
        "next_review_date": "2027-01-01",
        "reason": "",
    }
    return {k: v for k, v in data.items() if v is not None} | extra


def test_risk_form_saves_validates_and_audits_custom_values(client_for, users, org):
    rm = users[Role.RISK_MANAGER]
    _field(org, key="cost_centre", label="Cost centre", required=True)
    _field(org, key="budget", kind="number", label="Budget")
    _field(org, key="go_live", kind="date", label="Go-live")
    _field(org, key="region", kind="choice", choices=["EMEA", "APAC"], label="Region")
    _field(org, key="ticket", kind="url", label="Ticket")
    risk = make_risk(rm)
    c = client_for(Role.RISK_MANAGER)
    url = reverse("risks:edit", args=[risk.ref])
    page = c.get(url).content.decode()
    assert "Additional fields" in page and 'name="cf_cost_centre"' in page
    # Required field missing and an invalid choice are form errors.
    bad = c.post(url, _risk_post(risk, cf_region="Mars"))
    assert bad.status_code == 200
    risk.refresh_from_db()
    assert risk.custom == {}
    resp = c.post(
        url,
        _risk_post(
            risk,
            cf_cost_centre="CC-42",
            cf_budget="1250.50",
            cf_go_live="2027-03-01",
            cf_region="APAC",
            cf_ticket="https://jira.example.com/browse/R-1",
        ),
    )
    assert resp.status_code == 302, resp.context["form"].errors
    risk.refresh_from_db()
    assert risk.custom == {
        "cost_centre": "CC-42",
        "budget": 1250.5,
        "go_live": "2027-03-01",
        "region": "APAC",
        "ticket": "https://jira.example.com/browse/R-1",
    }
    ev = AuditEvent.objects.filter(object_type="risks.risk", action=Action.UPDATE).latest("pk")
    assert ev.changes["custom"][1]["cost_centre"] == "CC-42"
    detail = c.get(reverse("risks:detail", args=[risk.ref])).content.decode()
    assert "Cost centre" in detail and "CC-42" in detail
    assert 'href="https://jira.example.com/browse/R-1"' in detail
    # The edit form shows stored values back.
    assert 'value="CC-42"' in c.get(url).content.decode()


def test_values_of_hidden_definitions_are_preserved(client_for, users, org):
    rm = users[Role.RISK_MANAGER]
    f = _field(org, key="legacy", label="Legacy")
    risk = make_risk(rm)
    Risk.objects.filter(pk=risk.pk).update(custom={"legacy": "keep me", "orphan": 1})
    f.active = False
    f.save()
    _field(org, key="new", label="New")
    risk.refresh_from_db()
    c = client_for(Role.RISK_MANAGER)
    c.post(reverse("risks:edit", args=[risk.ref]), _risk_post(risk, cf_new="v"))
    risk.refresh_from_db()
    assert risk.custom == {"legacy": "keep me", "orphan": 1, "new": "v"}


def test_create_risk_with_custom_value(client_for, users, org):
    _field(org, key="cost_centre", label="Cost centre")
    risk_category = make_risk(users[Role.RISK_MANAGER]).category
    c = client_for(Role.RISK_MANAGER)
    data = {
        "title": "New one",
        "scenario": "s",
        "category": risk_category,
        "owner": users[Role.RISK_MANAGER].pk,
        "inherent_likelihood": 3,
        "inherent_impact": 3,
        "residual_likelihood": 2,
        "residual_impact": 2,
        "treatment": Treatment.choices[0][0],
        "status": RiskStatus.choices[0][0],
        "next_review_date": "2027-01-01",
        "cf_cost_centre": "CC-1",
    }
    resp = c.post(reverse("risks:create"), data)
    assert resp.status_code == 302, resp.context["form"].errors
    assert Risk.objects.get(title="New one").custom == {"cost_centre": "CC-1"}


def test_control_form_and_owner_form(client_for, users, org):
    _field(org, target="control", key="tool", label="Tool")
    ctl = make_control(org, "CTL-9")
    c = client_for(Role.RISK_MANAGER)
    url = reverse("controls:edit", args=[ctl.ref])
    page = c.get(url).content.decode()
    assert 'name="cf_tool"' in page
    data = {
        "ref": ctl.ref,
        "name": ctl.name,
        "description": "",
        "owner": "",
        "control_type": ctl.control_type,
        "status": ctl.status,
        "effectiveness": "",
        "test_frequency_days": "90",
        "cf_tool": "CrowdStrike",
    }
    resp = c.post(url, data)
    assert resp.status_code == 302, resp.context["form"].errors
    assert Control.objects.get(pk=ctl.pk).custom == {"tool": "CrowdStrike"}
    assert "CrowdStrike" in c.get(reverse("controls:detail", args=[ctl.ref])).content.decode()


def test_export_includes_custom_columns_safely(client_for, users, org):
    _field(org, key="note", label="Note")
    _field(org, key="budget", kind="number", label="Budget")
    risk = make_risk(users[Role.RISK_MANAGER])
    Risk.objects.filter(pk=risk.pk).update(custom={"note": "=HYPERLINK(1)", "budget": 7})
    resp = client_for(Role.ADMIN).get(reverse("risks:export"), {"format": "csv"})
    rows = list(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    header, row = rows[0], rows[1]
    assert header[-2:] == ["Budget", "Note"]  # definition order, then label
    assert row[-2:] == ["7", "'=HYPERLINK(1)"]


def test_formula_in_label_is_neutralised_in_export(client_for, users, org):
    _field(org, key="evil", label="=cmd()")
    make_risk(users[Role.RISK_MANAGER])
    resp = client_for(Role.ADMIN).get(reverse("risks:export"), {"format": "csv"})
    header = next(csv.reader(io.StringIO(resp.content.decode("utf-8-sig"))))
    assert header[-1] == "'=cmd()"


@pytest.mark.parametrize(
    ("value", "href"),
    [
        ("https://ok.example", "https://ok.example"),
        ("javascript:alert(1)", ""),
        ("data:text/html,x", ""),
    ],
)
def test_url_values_only_link_http(org, value, href):
    f = _field(org, kind="url")
    assert safe_href(f, value) == href


def test_values_for_respects_active_flag(users, org):
    risk = make_risk(users[Role.RISK_MANAGER])
    _field(org, key="a", label="A")
    _field(org, key="b", label="B", active=False)
    risk.custom = {"a": "x", "b": "y"}
    assert [(d.key, text) for d, text, _ in values_for(risk)] == [("a", "x")]


def test_delete_definition_keeps_values(client_for, users, org):
    f = _field(org, key="k", label="K")
    risk = make_risk(users[Role.RISK_MANAGER])
    Risk.objects.filter(pk=risk.pk).update(custom={"k": "v"})
    client_for(Role.ADMIN).post(reverse("org:custom_field_edit", args=[f.pk]), {"action": "delete"})
    assert not CustomField.objects.exists()
    risk.refresh_from_db()
    assert risk.custom == {"k": "v"}
    assert AuditEvent.objects.filter(action=Action.DELETE, object_type="org.customfield").exists()
