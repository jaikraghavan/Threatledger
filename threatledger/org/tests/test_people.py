"""Users & access admin pages: members, custom roles, identity providers."""

from __future__ import annotations

import pytest
from django.test import Client
from django.urls import reverse

from threatledger.accounts.models import CustomRole, IdentityProvider, Membership
from threatledger.accounts.permissions import can, capabilities, clear_role_cache
from threatledger.accounts.roles import Cap, Role
from threatledger.audit.models import Action, AuditEvent
from threatledger.org.models import BusinessUnit

PAGES: list[tuple[str, list[int]]] = [
    ("org:users", []),
    ("org:roles", []),
    ("org:role_create", []),
    ("org:sso", []),
    ("org:provider_create", []),
]


@pytest.mark.parametrize(("name", "args"), PAGES)
def test_pages_are_admin_only(client_for, name, args):
    assert client_for(Role.ADMIN).get(reverse(name, args=args)).status_code == 200
    for role in (Role.RISK_MANAGER, Role.AUDITOR, Role.VIEWER):
        assert client_for(role).get(reverse(name, args=args)).status_code == 403


def test_nav_shows_users_and_access_for_admins(client_for):
    assert "Users &amp; access" in client_for(Role.ADMIN).get("/").content.decode()
    assert "Users &amp; access" not in client_for(Role.VIEWER).get("/").content.decode()


def test_user_list_shows_members(client_for, users):
    body = client_for(Role.ADMIN).get(reverse("org:users")).content.decode()
    for u in users.values():
        assert u.username in body


def _membership(user, org) -> Membership:
    return Membership.objects.get(user=user, organisation=org)


def test_change_role_and_business_units(client_for, users, org):
    bu = BusinessUnit.objects.create(organisation=org, name="EMEA")
    m = _membership(users[Role.VIEWER], org)
    c = client_for(Role.ADMIN)
    resp = c.post(
        reverse("org:user_edit", args=[m.pk]), {"role": "auditor", "business_units": [bu.pk]}
    )
    assert resp.status_code == 302
    m.refresh_from_db()
    assert m.role == Role.AUDITOR and list(m.business_units.all()) == [bu]
    assert AuditEvent.objects.filter(action=Action.UPDATE, object_id=str(m.user_id)).exists()


def test_admin_cannot_change_own_role(client_for, users, org):
    m = _membership(users[Role.ADMIN], org)
    resp = client_for(Role.ADMIN).post(
        reverse("org:user_edit", args=[m.pk]), {"role": "viewer"}, follow=True
    )
    assert "cannot change your own role" in resp.content.decode()
    m.refresh_from_db()
    assert m.role == Role.ADMIN


def test_deactivate_and_reactivate(client_for, users, org):
    target = users[Role.VIEWER]
    web = Client()
    web.force_login(target)
    m = _membership(target, org)
    c = client_for(Role.ADMIN)
    c.post(reverse("org:user_edit", args=[m.pk]), {"action": "deactivate"})
    target.refresh_from_db()
    assert not target.is_active
    assert web.get(reverse("risks:list")).status_code == 302  # signed out
    c.post(reverse("org:user_edit", args=[m.pk]), {"action": "activate"})
    target.refresh_from_db()
    assert target.is_active


def test_admin_cannot_deactivate_self(client_for, users, org):
    m = _membership(users[Role.ADMIN], org)
    client_for(Role.ADMIN).post(reverse("org:user_edit", args=[m.pk]), {"action": "deactivate"})
    users[Role.ADMIN].refresh_from_db()
    assert users[Role.ADMIN].is_active


# ----------------------------------------------------------------------------- custom roles
def test_custom_role_replaces_capabilities(client_for, users, org):
    c = client_for(Role.ADMIN)
    resp = c.post(
        reverse("org:role_create"),
        {
            "name": "Vendor desk",
            "description": "TPRM team",
            "capabilities": [Cap.VIEW_RISKS.value, Cap.MANAGE_VENDORS.value, "bogus"],
        },
    )
    assert resp.status_code == 302
    role = CustomRole.objects.get(name="Vendor desk")
    assert set(role.capabilities) == {Cap.VIEW_RISKS.value, Cap.MANAGE_VENDORS.value}
    viewer = users[Role.VIEWER]
    m = _membership(viewer, org)
    c.post(reverse("org:user_edit", args=[m.pk]), {"role": "viewer", "custom_role": role.pk})
    clear_role_cache(viewer)
    assert capabilities(viewer) == frozenset({Cap.VIEW_RISKS, Cap.MANAGE_VENDORS})
    assert can(viewer, Cap.MANAGE_VENDORS)
    # Editing the role takes effect for its members.
    c.post(
        reverse("org:role_edit", args=[role.pk]),
        {"name": "Vendor desk", "capabilities": [Cap.VIEW_RISKS.value]},
    )
    clear_role_cache(viewer)
    assert capabilities(viewer) == frozenset({Cap.VIEW_RISKS})
    assert "custom: Vendor desk" in c.get(reverse("org:users")).content.decode()


def test_custom_role_needs_a_capability_and_unique_name(client_for, org):
    c = client_for(Role.ADMIN)
    resp = c.post(reverse("org:role_create"), {"name": "Empty"})
    assert "at least one capability" in resp.content.decode()
    CustomRole.objects.create(organisation=org, name="Dup", capabilities=["view_risks"])
    resp = c.post(reverse("org:role_create"), {"name": "dup", "capabilities": ["view_risks"]})
    assert resp.status_code == 200 and "already exists" in resp.content.decode()
    assert CustomRole.objects.filter(name__iexact="Dup").count() == 1


def test_role_in_use_cannot_be_deleted(client_for, users, org):
    role = CustomRole.objects.create(organisation=org, name="R", capabilities=["view_risks"])
    m = _membership(users[Role.VIEWER], org)
    m.custom_role = role
    m.save()
    c = client_for(Role.ADMIN)
    c.post(reverse("org:role_edit", args=[role.pk]), {"action": "delete"})
    assert CustomRole.objects.filter(pk=role.pk).exists()
    m.custom_role = None
    m.save()
    c.post(reverse("org:role_edit", args=[role.pk]), {"action": "delete"})
    assert not CustomRole.objects.filter(pk=role.pk).exists()


# ----------------------------------------------------------------------------- providers
def _provider_post(**over):
    data = {
        "name": "Okta",
        "slug": "okta",
        "kind": "oidc",
        "enabled": "on",
        "issuer": "https://acme.okta.com",
        "client_id": "abc",
        "client_secret_env": "OIDC_OKTA_SECRET",
        "scopes": "openid email profile",
        "email_attribute": "email",
        "name_attribute": "name",
        "groups_attribute": "groups",
        "allowed_domains": "acme.com",
        "default_role": "",
        "role_mapping_text": '{"grc": "risk_manager"}',
        "trust_idp_mfa": "on",
    }
    return data | over


def test_create_oidc_provider(client_for, monkeypatch):
    c = client_for(Role.ADMIN)
    assert c.post(reverse("org:provider_create"), _provider_post()).status_code == 302
    p = IdentityProvider.objects.get(slug="okta")
    assert p.role_mapping == {"grc": "risk_manager"} and p.enabled
    page = c.get(reverse("org:sso")).content.decode()
    assert "OIDC_OKTA_SECRET missing" in page
    monkeypatch.setenv("OIDC_OKTA_SECRET", "x")
    assert "secret set" in c.get(reverse("org:sso")).content.decode()
    edit = c.get(reverse("org:provider_edit", args=[p.pk])).content.decode()
    assert "/sso/okta/callback/" in edit and "/sso/okta/acs/" in edit


@pytest.mark.parametrize(
    ("over", "field_text"),
    [
        ({"client_secret_env": "lower-case"}, "environment variable name"),
        ({"client_secret_env": "DJANGO_SECRET_KEY"}, "starting with OIDC_"),
        ({"scopes": "email profile"}, "openid"),
        ({"role_mapping_text": "[1]"}, "JSON object"),
        ({"role_mapping_text": "{bad"}, "Not valid JSON"),
        ({"role_mapping_text": '{"g": "overlord"}'}, "overlord"),
        ({"auto_provision": "on", "role_mapping_text": ""}, "default role"),
    ],
)
def test_provider_validation(client_for, over, field_text):
    resp = client_for(Role.ADMIN).post(reverse("org:provider_create"), _provider_post(**over))
    assert resp.status_code == 200
    assert field_text in resp.content.decode()
    assert not IdentityProvider.objects.exists()


def test_enabled_saml_provider_needs_metadata(client_for):
    resp = client_for(Role.ADMIN).post(
        reverse("org:provider_create"), _provider_post(kind="saml", slug="adfs")
    )
    assert resp.status_code == 200 and "metadata" in resp.content.decode().lower()
    assert not IdentityProvider.objects.exists()
