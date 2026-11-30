"""SCIM 2.0 (RFC 7643/7644) Users and Groups for identity-provider provisioning.

- Users are members of the token's organisation. DELETE deactivates (users are never deleted:
  the audit log points at them). Superusers (break-glass) cannot be changed through SCIM.
- Groups are the five built-in roles; adding a member sets that role, removing it falls back to
  the token's default role.
"""

from __future__ import annotations

import re
from typing import Any

from django.db import transaction
from django.urls import reverse
from drf_spectacular.utils import extend_schema
from rest_framework.parsers import JSONParser
from rest_framework.renderers import JSONRenderer
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from threatledger.accounts.models import Membership, User
from threatledger.accounts.permissions import AUTHENTICATED, clear_role_cache
from threatledger.accounts.roles import Role
from threatledger.audit.models import Action
from threatledger.audit.services import record

from .auth import IsScimClient, ScimAuthentication, ScimThrottle
from .models import ScimToken

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
FILTER_RE = re.compile(
    r'^\s*(userName|externalId|emails(?:\[type eq "work"\])?(?:\.value)?|displayName)'
    r'\s+eq\s+"([^"]*)"\s*$',
    re.IGNORECASE,
)


class ScimRenderer(JSONRenderer):
    media_type = "application/scim+json"


class ScimParser(JSONParser):
    media_type = "application/scim+json"


def scim_error(status: int, detail: str, scim_type: str | None = None) -> Response:
    body: dict[str, Any] = {"schemas": [ERROR_SCHEMA], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return Response(body, status=status)


@extend_schema(exclude=True)  # SCIM is its own protocol (RFC 7644), not part of /api/
class _Base(APIView):
    tl_access = AUTHENTICATED  # the SCIM client principal; IsScimClient checks the token
    authentication_classes = [ScimAuthentication]
    permission_classes = [IsScimClient]
    throttle_classes = [ScimThrottle]
    renderer_classes = [ScimRenderer, JSONRenderer]
    parser_classes = [ScimParser, JSONParser]

    def token(self, request: Request) -> ScimToken:
        assert isinstance(request.auth, ScimToken)  # noqa: S101 - guaranteed by IsScimClient
        return request.auth

    def members(self, request: Request) -> Any:
        return User.objects.filter(memberships__organisation=self.token(request).organisation)

    def audit(self, request: Request, action: str, user: User, changes: dict[str, Any]) -> None:
        record(
            action,
            user,
            changes={**changes, "via": [None, f"scim:{self.token(request).name}"]},
        )


def _role_of(user: User, org_id: int) -> str | None:
    m = Membership.objects.filter(user=user, organisation_id=org_id).first()
    return m.role if m else None


def user_resource(request: Request, user: User, org_id: int) -> dict[str, Any]:
    role = _role_of(user, org_id)
    return {
        "schemas": [USER_SCHEMA],
        "id": str(user.pk),
        "externalId": user.scim_external_id or None,
        "userName": user.username,
        "name": {"givenName": user.first_name, "familyName": user.last_name},
        "displayName": str(user),
        "emails": [{"value": user.email, "primary": True, "type": "work"}],
        "active": user.is_active,
        "groups": [{"value": role, "display": Role(role).label}] if role else [],
        "meta": {
            "resourceType": "User",
            "created": user.date_joined.isoformat(),
            "location": request.build_absolute_uri(reverse("scim:user", args=[user.pk])),
        },
    }


def _email_from(data: dict[str, Any]) -> str:
    emails = data.get("emails") or []
    if isinstance(emails, list):
        primary = next((e for e in emails if isinstance(e, dict) and e.get("primary")), None)
        chosen = primary or next((e for e in emails if isinstance(e, dict)), None)
        if chosen and chosen.get("value"):
            return str(chosen["value"]).strip().lower()
    user_name = str(data.get("userName") or "")
    return user_name.lower() if "@" in user_name else ""


def _apply(user: User, data: dict[str, Any]) -> dict[str, list[Any]]:
    """Apply SCIM user attributes; returns the changes for the audit log."""
    changes: dict[str, list[Any]] = {}

    def setattr_(field: str, value: Any) -> None:
        if getattr(user, field) != value:
            changes[field] = [getattr(user, field), value]
            setattr(user, field, value)

    if data.get("userName"):
        setattr_("username", str(data["userName"])[:150])
    name = data.get("name") or {}
    if isinstance(name, dict):
        if "givenName" in name:
            setattr_("first_name", str(name.get("givenName") or "")[:150])
        if "familyName" in name:
            setattr_("last_name", str(name.get("familyName") or "")[:150])
    email = _email_from(data)
    if email:
        setattr_("email", email)
    if "externalId" in data:
        setattr_("scim_external_id", str(data.get("externalId") or "")[:200])
    if "active" in data:
        setattr_(
            "is_active",
            bool(data["active"])
            if not isinstance(data["active"], str)
            else data["active"].lower() == "true",
        )
    return changes


class ServiceProviderConfigView(_Base):
    def get(self, request: Request) -> Response:
        return Response(
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
                "filter": {"supported": True, "maxResults": 200},
                "changePassword": {"supported": False},
                "sort": {"supported": False},
                "etag": {"supported": False},
                "authenticationSchemes": [
                    {
                        "type": "oauthbearertoken",
                        "name": "Bearer token",
                        "primary": True,
                        "description": "A ThreatLedger SCIM token (scim_…).",
                    }
                ],
            }
        )


class ResourceTypesView(_Base):
    def get(self, request: Request) -> Response:
        types = [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER_SCHEMA,
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": GROUP_SCHEMA,
            },
        ]
        return Response({"schemas": [LIST_SCHEMA], "totalResults": 2, "Resources": types})


class UsersView(_Base):
    def get(self, request: Request) -> Response:
        qs = self.members(request).filter(is_superuser=False).order_by("pk")
        flt = request.query_params.get("filter", "")
        if flt:
            m = FILTER_RE.match(flt)
            if m is None:
                return scim_error(400, "Unsupported filter.", "invalidFilter")
            attr, value = m.group(1).lower(), m.group(2)
            if attr == "username":
                qs = qs.filter(username__iexact=value)
            elif attr == "externalid":
                qs = qs.filter(scim_external_id=value)
            elif attr == "displayname":
                qs = qs.filter(username__iexact=value)
            else:
                qs = qs.filter(email__iexact=value)
        try:
            start = max(1, int(request.query_params.get("startIndex", 1)))
            count = min(200, max(0, int(request.query_params.get("count", 100))))
        except ValueError:
            return scim_error(400, "startIndex and count must be integers.", "invalidValue")
        total = qs.count()
        org_id = self.token(request).organisation_id
        page = list(qs[start - 1 : start - 1 + count])
        return Response(
            {
                "schemas": [LIST_SCHEMA],
                "totalResults": total,
                "startIndex": start,
                "itemsPerPage": len(page),
                "Resources": [user_resource(request, u, org_id) for u in page],
            }
        )

    @transaction.atomic
    def post(self, request: Request) -> Response:
        data = request.data if isinstance(request.data, dict) else {}
        user_name = str(data.get("userName") or "").strip()
        email = _email_from(data)
        if not user_name or not email:
            return scim_error(400, "userName and an email are required.", "invalidValue")
        if (
            User.objects.filter(username__iexact=user_name).exists()
            or User.objects.filter(email__iexact=email).exists()
        ):
            return scim_error(409, "A user with this userName or email exists.", "uniqueness")
        token = self.token(request)
        user = User(username=user_name[:150], email=email)
        _apply(user, data)
        user.set_unusable_password()
        user.save()
        Membership.objects.create(
            user=user, organisation=token.organisation, role=token.default_role
        )
        self.audit(request, Action.CREATE, user, {"role": [None, token.default_role]})
        return Response(user_resource(request, user, token.organisation_id), status=201)


class UserView(_Base):
    def _user(self, request: Request, pk: str) -> User | None:
        if not str(pk).isdigit():
            return None
        return self.members(request).filter(pk=int(pk)).first()

    def get(self, request: Request, pk: str) -> Response:
        user = self._user(request, pk)
        if user is None or user.is_superuser:
            return scim_error(404, "User not found.")
        return Response(user_resource(request, user, self.token(request).organisation_id))

    @transaction.atomic
    def put(self, request: Request, pk: str) -> Response:
        return self._update(request, pk, request.data if isinstance(request.data, dict) else {})

    @transaction.atomic
    def patch(self, request: Request, pk: str) -> Response:
        data = request.data if isinstance(request.data, dict) else {}
        merged: dict[str, Any] = {}
        for op in data.get("Operations") or []:
            if not isinstance(op, dict) or str(op.get("op", "")).lower() not in ("replace", "add"):
                continue
            path, value = op.get("path"), op.get("value")
            if not path and isinstance(value, dict):
                for key, val in value.items():
                    _merge_path(merged, str(key), val)
            elif path:
                _merge_path(merged, str(path), value)
        return self._update(request, pk, merged)

    def _update(self, request: Request, pk: str, data: dict[str, Any]) -> Response:
        user = self._user(request, pk)
        if user is None or user.is_superuser:
            return scim_error(404, "User not found.")
        changes = _apply(user, data)
        clash = User.objects.exclude(pk=user.pk)
        if (
            clash.filter(username__iexact=user.username).exists()
            or clash.filter(email__iexact=user.email).exists()
        ):
            return scim_error(409, "userName or email already in use.", "uniqueness")
        if changes:
            user.save()
            self.audit(request, Action.UPDATE, user, changes)
        return Response(user_resource(request, user, self.token(request).organisation_id))

    @transaction.atomic
    def delete(self, request: Request, pk: str) -> Response:
        user = self._user(request, pk)
        if user is None or user.is_superuser:
            return scim_error(404, "User not found.")
        if user.is_active:
            user.is_active = False
            user.save(update_fields=["is_active"])
            self.audit(request, Action.UPDATE, user, {"is_active": [True, False]})
        return Response(status=204)


def _merge_path(merged: dict[str, Any], path: str, value: Any) -> None:
    """Fold a SCIM PATCH path into the attribute dict ``_apply`` understands."""
    p = path.strip()
    low = p.lower()
    if low.startswith("name."):
        merged.setdefault("name", {})[p.split(".", 1)[1]] = value
    elif low.startswith("emails"):
        merged["emails"] = value if isinstance(value, list) else [{"value": value, "primary": True}]
    elif low in ("active", "username", "externalid"):
        merged[{"active": "active", "username": "userName", "externalid": "externalId"}[low]] = (
            value
        )


def group_resource(request: Request, role: Role, org_id: int) -> dict[str, Any]:
    members = User.objects.filter(
        memberships__organisation_id=org_id, memberships__role=role, is_superuser=False
    ).order_by("pk")
    return {
        "schemas": [GROUP_SCHEMA],
        "id": role.value,
        "displayName": role.label,
        "members": [{"value": str(u.pk), "display": u.username} for u in members],
        "meta": {
            "resourceType": "Group",
            "location": request.build_absolute_uri(reverse("scim:group", args=[role.value])),
        },
    }


# Admin is granted only inside ThreatLedger: a leaked SCIM token must not be a path to it.
SCIM_ROLES = [r for r in Role if r != Role.ADMIN]


class GroupsView(_Base):
    def get(self, request: Request) -> Response:
        org_id = self.token(request).organisation_id
        roles = list(SCIM_ROLES)
        flt = request.query_params.get("filter", "")
        if flt:
            m = re.match(r'^\s*displayName\s+eq\s+"([^"]*)"\s*$', flt, re.IGNORECASE)
            if m is None:
                return scim_error(400, "Unsupported filter.", "invalidFilter")
            roles = [r for r in roles if r.label.lower() == m.group(1).lower()]
        res = [group_resource(request, r, org_id) for r in roles]
        return Response(
            {
                "schemas": [LIST_SCHEMA],
                "totalResults": len(res),
                "startIndex": 1,
                "itemsPerPage": len(res),
                "Resources": res,
            }
        )


class GroupView(_Base):
    def get(self, request: Request, pk: str) -> Response:
        if pk not in {r.value for r in SCIM_ROLES}:
            return scim_error(404, "Group not found.")
        return Response(group_resource(request, Role(pk), self.token(request).organisation_id))

    @transaction.atomic
    def patch(self, request: Request, pk: str) -> Response:
        if pk not in {r.value for r in SCIM_ROLES}:
            return scim_error(404, "Group not found.")
        role, token = Role(pk), self.token(request)
        data = request.data if isinstance(request.data, dict) else {}
        for op in data.get("Operations") or []:
            if not isinstance(op, dict):
                continue
            kind = str(op.get("op", "")).lower()
            path = str(op.get("path") or "")
            ids: list[str] = []
            if isinstance(op.get("value"), list):
                ids = [str(v.get("value")) for v in op["value"] if isinstance(v, dict)]
            m = re.match(r'^members\[value eq "([^"]+)"\]$', path)
            if m:
                ids.append(m.group(1))
            if kind == "add":
                self._set(request, ids, role)
            elif kind == "remove":
                self._unset(request, ids, role, Role(token.default_role))
            elif kind == "replace" and path in ("", "members"):
                current = {
                    m["value"]
                    for m in group_resource(request, role, token.organisation_id)["members"]
                }
                self._unset(request, list(current - set(ids)), role, Role(token.default_role))
                self._set(request, ids, role)
        return Response(group_resource(request, role, token.organisation_id))

    def _users(self, request: Request, ids: list[str]) -> list[User]:
        numeric = [int(i) for i in ids if str(i).isdigit()]
        org_id = self.token(request).organisation_id
        admins = Membership.objects.filter(organisation_id=org_id, role=Role.ADMIN)
        return list(
            self.members(request)
            .filter(pk__in=numeric, is_superuser=False)
            .exclude(pk__in=admins.values("user_id"))
        )

    def _set(self, request: Request, ids: list[str], role: Role) -> None:
        org = self.token(request).organisation
        for user in self._users(request, ids):
            m = Membership.objects.get(user=user, organisation=org)
            if m.role != role:
                before, m.role = m.role, role
                m.save(update_fields=["role"])
                clear_role_cache(user)
                self.audit(request, Action.UPDATE, user, {"role": [before, role]})

    def _unset(self, request: Request, ids: list[str], role: Role, fallback: Role) -> None:
        org = self.token(request).organisation
        for user in self._users(request, ids):
            m = Membership.objects.get(user=user, organisation=org)
            if m.role == role and role != fallback:
                m.role = fallback
                m.save(update_fields=["role"])
                self.audit(request, Action.UPDATE, user, {"role": [role, fallback]})
