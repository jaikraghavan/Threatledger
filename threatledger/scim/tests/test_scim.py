"""SCIM 2.0 provisioning (RFC 7643/7644): authentication, Users, Groups (= built-in roles)."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from threatledger.accounts.models import Membership, User
from threatledger.accounts.roles import Role
from threatledger.audit.models import Action, AuditEvent
from threatledger.scim.models import ScimToken

CT = "application/scim+json"


@pytest.fixture
def token(org, users) -> tuple[ScimToken, str]:
    return ScimToken.issue(
        organisation=org, user=users[Role.ADMIN], name="Entra", days=30, role=Role.VIEWER
    )


@pytest.fixture
def scim(token) -> Client:
    return Client(HTTP_AUTHORIZATION=f"Bearer {token[1]}")


def _post(c: Client, url: str, body: dict[str, Any]) -> Any:
    return c.post(url, json.dumps(body), content_type=CT)


def _patch(c: Client, url: str, ops: list[dict[str, Any]]) -> Any:
    body = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": ops}
    return c.patch(url, json.dumps(body), content_type=CT)


def _new_user(scim: Client, name: str = "pat@example.com", **extra: Any) -> dict[str, Any]:
    body = {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name,
        "externalId": f"ext-{name}",
        "name": {"givenName": "Pat", "familyName": "Lee"},
        "emails": [{"value": name, "primary": True, "type": "work"}],
        "active": True,
    } | extra
    resp = _post(scim, reverse("scim:users"), body)
    assert resp.status_code == 201, resp.content
    return resp.json()


# ----------------------------------------------------------------------------- auth
@pytest.mark.parametrize(
    "header",
    [None, "Bearer nope", "Bearer scim_00000000_aaaaaaaaaaaaaaaaaaaaaaaa", "Basic abc"],
)
def test_requires_a_valid_token(db, token, header):
    c = Client(HTTP_AUTHORIZATION=header) if header else Client()
    resp = c.get(reverse("scim:users"))
    assert resp.status_code == 401
    assert resp["WWW-Authenticate"].startswith("Bearer")


def test_revoked_and_expired_tokens_fail(token, scim):
    t, _ = token
    t.expires_at = timezone.now() - timedelta(seconds=1)
    t.save()
    assert scim.get(reverse("scim:users")).status_code == 401
    t.expires_at = timezone.now() + timedelta(days=1)
    t.revoked_at = timezone.now()
    t.save()
    assert scim.get(reverse("scim:users")).status_code == 401


def test_session_users_cannot_use_scim(client_for):
    assert client_for(Role.ADMIN).get(reverse("scim:users")).status_code == 401


def test_token_last_used_and_stored_hashed(token, scim):
    t, raw = token
    scim.get(reverse("scim:config"))
    t.refresh_from_db()
    assert t.last_used_at is not None
    assert raw not in t.token_hash and t.prefix in raw


def test_discovery_endpoints(scim):
    cfg = scim.get(reverse("scim:config"))
    assert cfg.status_code == 200 and cfg["Content-Type"].startswith(CT)
    assert cfg.json()["patch"]["supported"] is True
    types = scim.get(reverse("scim:resource_types")).json()
    assert {r["name"] for r in types["Resources"]} == {"User", "Group"}


# ----------------------------------------------------------------------------- users
def test_create_user_gets_default_role_and_is_audited(scim, org):
    res = _new_user(scim)
    user = User.objects.get(pk=int(res["id"]))
    assert (user.email, user.first_name, user.scim_external_id) == (
        "pat@example.com",
        "Pat",
        "ext-pat@example.com",
    )
    assert not user.has_usable_password()
    assert Membership.objects.get(user=user, organisation=org).role == Role.VIEWER
    ev = AuditEvent.objects.filter(action=Action.CREATE, object_id=str(user.pk)).get()
    assert ev.changes["via"] == [None, "scim:Entra"]
    assert res["groups"] == [{"value": "viewer", "display": "Viewer"}]


def test_create_conflict_and_validation(scim, users):
    _new_user(scim)
    assert _post(scim, reverse("scim:users"), {"userName": "PAT@example.com"}).status_code in (
        400,
        409,
    )
    dup = _post(
        scim,
        reverse("scim:users"),
        {"userName": "other", "emails": [{"value": "pat@example.com"}]},
    )
    assert dup.status_code == 409 and dup.json()["scimType"] == "uniqueness"
    assert _post(scim, reverse("scim:users"), {"userName": "x"}).status_code == 400


def test_list_filter_and_paging(scim, users):
    _new_user(scim, "a@example.com")
    _new_user(scim, "b@example.com")
    resp = scim.get(reverse("scim:users"), {"filter": 'userName eq "A@example.com"'}).json()
    assert resp["totalResults"] == 1 and resp["Resources"][0]["userName"] == "a@example.com"
    resp = scim.get(reverse("scim:users"), {"filter": 'externalId eq "ext-b@example.com"'})
    assert resp.json()["totalResults"] == 1
    page = scim.get(reverse("scim:users"), {"startIndex": 2, "count": 1}).json()
    assert page["itemsPerPage"] == 1 and page["startIndex"] == 2
    assert page["totalResults"] == len(users) + 2
    bad = scim.get(reverse("scim:users"), {"filter": 'userName co "a"'})
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidFilter"


def test_superusers_are_invisible(scim, org):
    root = User.objects.create_superuser("root", "root@example.com", "x-very-long-password-1")
    Membership.objects.create(user=root, organisation=org, role=Role.ADMIN)
    names = [r["userName"] for r in scim.get(reverse("scim:users")).json()["Resources"]]
    assert "root" not in names
    url = reverse("scim:user", args=[root.pk])
    assert scim.get(url).status_code == 404
    assert (
        _patch(scim, url, [{"op": "replace", "path": "active", "value": False}]).status_code == 404
    )
    assert scim.delete(url).status_code == 404
    root.refresh_from_db()
    assert root.is_active


def test_users_outside_the_org_are_invisible(scim):
    stranger = User.objects.create_user("stranger", "s@example.com", "pw-long-enough-123")
    assert scim.get(reverse("scim:user", args=[stranger.pk])).status_code == 404


def test_patch_and_put_update_attributes(scim):
    res = _new_user(scim)
    url = reverse("scim:user", args=[res["id"]])
    resp = _patch(
        scim,
        url,
        [
            {"op": "replace", "path": "name.familyName", "value": "Ng"},
            {"op": "replace", "value": {"externalId": "e2"}},
        ],
    )
    assert resp.status_code == 200
    user = User.objects.get(pk=int(res["id"]))
    assert (user.last_name, user.scim_external_id) == ("Ng", "e2")
    put = scim.put(
        url,
        json.dumps({"userName": "pat@example.com", "emails": [{"value": "pat2@example.com"}]}),
        content_type=CT,
    )
    assert put.status_code == 200 and put.json()["emails"][0]["value"] == "pat2@example.com"


def test_update_conflict(scim, users):
    res = _new_user(scim)
    url = reverse("scim:user", args=[res["id"]])
    resp = _patch(scim, url, [{"op": "replace", "path": "userName", "value": "viewer"}])
    assert resp.status_code == 409
    assert User.objects.get(pk=int(res["id"])).username == "pat@example.com"


def test_deactivate_by_patch_and_delete_keeps_the_account(scim):
    res = _new_user(scim)
    url = reverse("scim:user", args=[res["id"]])
    _patch(scim, url, [{"op": "replace", "path": "active", "value": "False"}])
    assert not User.objects.get(pk=int(res["id"])).is_active
    _patch(scim, url, [{"op": "replace", "path": "active", "value": True}])
    assert scim.delete(url).status_code == 204
    user = User.objects.get(pk=int(res["id"]))  # never hard-deleted (audit history)
    assert not user.is_active


def test_deactivated_user_loses_session(scim, make_user):
    user = make_user(Role.VIEWER, username="sam")
    web = Client()
    web.force_login(user)
    assert web.get(reverse("risks:list")).status_code == 200
    scim.delete(reverse("scim:user", args=[user.pk]))
    assert web.get(reverse("risks:list")).status_code == 302


# ----------------------------------------------------------------------------- groups
def test_groups_are_roles_without_admin(scim, users):
    resp = scim.get(reverse("scim:groups")).json()
    ids = {g["id"] for g in resp["Resources"]}
    assert ids == {r.value for r in Role} - {"admin"}
    auditors = scim.get(reverse("scim:group", args=["auditor"])).json()
    assert [m["display"] for m in auditors["members"]] == ["auditor"]
    assert scim.get(reverse("scim:group", args=["admin"])).status_code == 404
    flt = scim.get(reverse("scim:groups"), {"filter": 'displayName eq "Auditor"'}).json()
    assert flt["totalResults"] == 1


def test_group_patch_add_remove_replace(scim, org):
    res = _new_user(scim)
    uid = res["id"]
    url = reverse("scim:group", args=["risk_manager"])
    _patch(scim, url, [{"op": "add", "path": "members", "value": [{"value": uid}]}])
    m = Membership.objects.get(user_id=int(uid), organisation=org)
    assert m.role == Role.RISK_MANAGER
    _patch(scim, url, [{"op": "remove", "path": f'members[value eq "{uid}"]'}])
    m.refresh_from_db()
    assert m.role == Role.VIEWER  # back to the token's default role
    other = _new_user(scim, "q@example.com")
    _patch(scim, url, [{"op": "add", "path": "members", "value": [{"value": uid}]}])
    _patch(scim, url, [{"op": "replace", "path": "members", "value": [{"value": other["id"]}]}])
    roles = dict(
        Membership.objects.filter(user_id__in=[int(uid), int(other["id"])]).values_list(
            "user_id", "role"
        )
    )
    assert roles == {int(uid): Role.VIEWER, int(other["id"]): Role.RISK_MANAGER}
    assert AuditEvent.objects.filter(object_id=uid, changes__via=[None, "scim:Entra"]).exists()


def test_scim_cannot_grant_or_remove_admin(scim, users, org):
    admin = users[Role.ADMIN]
    resp = _patch(
        scim,
        reverse("scim:group", args=["admin"]),
        [{"op": "add", "path": "members", "value": [{"value": str(users[Role.VIEWER].pk)}]}],
    )
    assert resp.status_code == 404
    _patch(
        scim,
        reverse("scim:group", args=["viewer"]),
        [{"op": "add", "path": "members", "value": [{"value": str(admin.pk)}]}],
    )
    assert Membership.objects.get(user=users[Role.VIEWER], organisation=org).role == Role.VIEWER
    assert Membership.objects.get(user=admin, organisation=org).role == Role.ADMIN


def test_admin_page_issues_and_revokes_tokens(client_for, org):
    c = client_for(Role.ADMIN)
    resp = c.post(reverse("org:scim_issue"), {"name": "Okta", "days": "90", "role": "auditor"})
    assert resp.status_code == 200 and resp["Cache-Control"] == "no-store"
    raw = resp.context["raw"]
    assert raw.startswith("scim_") and raw in resp.content.decode()
    t = ScimToken.objects.get(name="Okta")
    assert t.default_role == Role.AUDITOR and t.matches(raw)
    assert raw not in c.get(reverse("org:sso")).content.decode()  # shown once only
    scim = Client(HTTP_AUTHORIZATION=f"Bearer {raw}")
    assert scim.get(reverse("scim:users")).status_code == 200
    c.post(reverse("org:scim_revoke", args=[t.pk]))
    assert scim.get(reverse("scim:users")).status_code == 401


def test_admin_cannot_issue_admin_default_role(client_for):
    c = client_for(Role.ADMIN)
    c.post(reverse("org:scim_issue"), {"name": "X", "days": "90", "role": "admin"})
    assert not ScimToken.objects.filter(name="X").exists()
    c.post(reverse("org:scim_issue"), {"name": "Y", "days": "9999", "role": "viewer"})
    assert not ScimToken.objects.filter(name="Y").exists()
