"""Users & access pages (MANAGE_USERS): members, custom roles, SSO providers, SCIM tokens."""

from __future__ import annotations

import json
from typing import Any

from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from threatledger.accounts import admin_services as svc
from threatledger.accounts.models import CustomRole, IdentityProvider, Membership
from threatledger.accounts.permissions import access, current_organisation
from threatledger.accounts.roles import ROLE_CAPABILITIES, Cap, Role
from threatledger.core.forms import style_form

from .models import BusinessUnit

CAP_GROUPS = [
    ("Read", [c for c in Cap if c.value.startswith(("view_", "export_"))]),
    (
        "Risk, controls & compliance",
        [
            Cap.EDIT_RISKS,
            Cap.APPROVE_ACCEPTANCE,
            Cap.EDIT_ANY_CONTROL,
            Cap.EDIT_OWN_CONTROL,
            Cap.UPLOAD_EVIDENCE,
            Cap.REVIEW_EVIDENCE,
            Cap.APPROVE_CONTROL_CHANGES,
            Cap.EDIT_FRAMEWORKS,
            Cap.EDIT_MAPPINGS,
        ],
    ),
    (
        "Governance",
        [
            Cap.MANAGE_AUDITS,
            Cap.PERFORM_AUDITS,
            Cap.RAISE_FINDINGS,
            Cap.EDIT_FINDINGS,
            Cap.UPDATE_OWN_FINDING,
            Cap.REQUEST_EXCEPTION,
            Cap.APPROVE_EXCEPTION,
            Cap.EDIT_POLICIES,
            Cap.APPROVE_POLICIES,
        ],
    ),
    (
        "Operations",
        [
            Cap.MANAGE_TASKS,
            Cap.COMMENT,
            Cap.MANAGE_VENDORS,
            Cap.MANAGE_PRIVACY,
            Cap.APPROVE_DPIA,
            Cap.MANAGE_INCIDENTS,
            Cap.REPORT_INCIDENT,
            Cap.MANAGE_RESILIENCE,
        ],
    ),
    ("Administration", [Cap.MANAGE_USERS, Cap.MANAGE_SETTINGS, Cap.RUN_IMPORTS]),
]


def _label(cap: Cap) -> str:
    return cap.value.replace("_", " ").capitalize()


def _tabs(active: str) -> list[tuple[str, str, str, bool]]:
    return [
        (key, label, reverse(name), key == active)
        for key, label, name in (
            ("users", "Users", "org:users"),
            ("roles", "Custom roles", "org:roles"),
            ("sso", "Single sign-on & SCIM", "org:sso"),
        )
    ]


def _post_only(request: HttpRequest) -> None:
    if request.method != "POST":
        raise PermissionDenied("POST required")


# ----------------------------------------------------------------------------- users
@access(Cap.MANAGE_USERS)
def users(request: HttpRequest) -> HttpResponse:
    from threatledger.accounts.mfa import has_mfa

    rows = [
        (m, has_mfa(m.user), m.user.external_identities.count()) for m in svc.members(request.user)
    ]
    return render(request, "org/users.html", {"rows": rows, "tabs": _tabs("users")})


@access(Cap.MANAGE_USERS)
def user_edit(request: HttpRequest, pk: int) -> HttpResponse:
    org = current_organisation(request.user)
    m = get_object_or_404(
        Membership.objects.select_related("user", "custom_role"), pk=pk, organisation=org
    )
    roles = CustomRole.objects.filter(organisation=org)
    units = BusinessUnit.objects.filter(organisation=org)
    if request.method == "POST":
        try:
            if request.POST.get("action") in ("deactivate", "activate"):
                svc.set_active(
                    m.user, user=request.user, active=request.POST["action"] == "activate"
                )
            else:
                cr = request.POST.get("custom_role")
                svc.set_membership(
                    m,
                    user=request.user,
                    role=request.POST.get("role", m.role),
                    custom_role=roles.filter(pk=cr).first() if cr else None,
                    business_units=units.filter(pk__in=request.POST.getlist("business_units")),
                )
        except svc.AdminError as exc:
            messages.error(request, str(exc))
        else:
            messages.success(request, f"{m.user} updated.")
        return redirect("org:user_edit", m.pk)
    from threatledger.accounts.mfa import has_totp

    return render(
        request,
        "org/user_edit.html",
        {
            "m": m,
            "roles": Role.choices,
            "custom_roles": roles,
            "units": units,
            "selected_units": set(m.business_units.values_list("pk", flat=True)),
            "identities": m.user.external_identities.select_related("provider"),
            "keys": m.user.security_keys.count(),
            "totp": has_totp(m.user),
            "tabs": _tabs("users"),
        },
    )


# ----------------------------------------------------------------------------- custom roles
@access(Cap.MANAGE_USERS)
def roles(request: HttpRequest) -> HttpResponse:
    org = current_organisation(request.user)
    builtin = [(r, sorted(c.value for c in ROLE_CAPABILITIES[r])) for r in Role]
    return render(
        request,
        "org/roles.html",
        {
            "custom": CustomRole.objects.filter(organisation=org).prefetch_related("members"),
            "builtin": builtin,
            "tabs": _tabs("roles"),
        },
    )


@access(Cap.MANAGE_USERS)
def role_form(request: HttpRequest, pk: int | None = None) -> HttpResponse:
    org = current_organisation(request.user)
    role = get_object_or_404(CustomRole, pk=pk, organisation=org) if pk else None
    errors: list[str] = []
    selected = set(role.capabilities) if role else set()
    if request.method == "POST":
        if request.POST.get("action") == "delete" and role is not None:
            try:
                svc.delete_role(role, user=request.user)
            except svc.AdminError as exc:
                messages.error(request, str(exc))
                return redirect("org:role_edit", role.pk)
            messages.success(request, "Role deleted.")
            return redirect("org:roles")
        selected = set(request.POST.getlist("capabilities"))
        try:
            role = svc.save_role(
                role,
                user=request.user,
                name=request.POST.get("name", ""),
                description=request.POST.get("description", ""),
                caps=list(selected),
            )
        except ValidationError as exc:
            errors = [f"{k}: {' '.join(v)}" for k, v in exc.message_dict.items()]
        except svc.AdminError as exc:
            errors = [str(exc)]
        else:
            messages.success(request, f"Role “{role.name}” saved.")
            return redirect("org:roles")
    groups = [
        (title, [(c.value, _label(c), c.value in selected) for c in caps])
        for title, caps in CAP_GROUPS
    ]
    return render(
        request,
        "org/role_form.html",
        {
            "role": role,
            "groups": groups,
            "errors": errors,
            "name": request.POST.get("name", role.name if role else ""),
            "description": request.POST.get("description", role.description if role else ""),
            "tabs": _tabs("roles"),
        },
    )


# ----------------------------------------------------------------------------- SSO & SCIM
class ProviderForm(forms.ModelForm):
    role_mapping_text = forms.CharField(
        label="Group → role mapping (JSON)",
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text='e.g. {"grc-admins": "admin", "auditors": "auditor"}',
    )

    class Meta:
        model = IdentityProvider
        fields = [
            "name",
            "slug",
            "kind",
            "enabled",
            "issuer",
            "client_id",
            "client_secret_env",
            "scopes",
            "idp_metadata_xml",
            "email_attribute",
            "name_attribute",
            "groups_attribute",
            "allowed_domains",
            "auto_provision",
            "default_role",
            "trust_idp_mfa",
        ]
        widgets = {"idp_metadata_xml": forms.Textarea(attrs={"rows": 6})}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["issuer"].assume_scheme = "https"  # type: ignore[attr-defined]
        if self.instance.pk:
            self.initial["role_mapping_text"] = json.dumps(self.instance.role_mapping or {})
        style_form(self)

    def clean_role_mapping_text(self) -> dict[str, str]:
        raw = (self.cleaned_data.get("role_mapping_text") or "").strip()
        if not raw:
            return {}
        try:
            value = json.loads(raw)
        except ValueError as exc:
            raise forms.ValidationError("Not valid JSON.") from exc
        if not isinstance(value, dict):
            raise forms.ValidationError("Use a JSON object.")
        return {str(k): str(v) for k, v in value.items()}


@access(Cap.MANAGE_USERS)
def sso(request: HttpRequest) -> HttpResponse:
    from threatledger.scim.models import ScimToken

    org = current_organisation(request.user)
    providers = IdentityProvider.objects.filter(organisation=org)
    return render(
        request,
        "org/sso.html",
        {
            "providers": [
                (p, svc.secret_configured(p) if p.kind == "oidc" else None) for p in providers
            ],
            "tokens": ScimToken.objects.filter(organisation=org),
            "roles": [(v, label) for v, label in Role.choices if v != Role.ADMIN],
            "scim_base": request.build_absolute_uri(reverse("scim:users")).rsplit("/Users", 1)[0],
            "tabs": _tabs("sso"),
        },
    )


@access(Cap.MANAGE_USERS)
def provider_form(request: HttpRequest, pk: int | None = None) -> HttpResponse:
    org = current_organisation(request.user)
    provider = get_object_or_404(IdentityProvider, pk=pk, organisation=org) if pk else None
    form = ProviderForm(request.POST or None, instance=provider)
    if request.method == "POST" and form.is_valid():
        data = dict(form.cleaned_data)
        data["role_mapping"] = data.pop("role_mapping_text")
        try:
            provider = svc.save_provider(provider, user=request.user, data=data)
        except ValidationError as exc:
            for field, errs in exc.message_dict.items():
                form.add_error(field if field in form.fields else None, errs)
        except svc.AdminError as exc:
            form.add_error(None, str(exc))
        else:
            messages.success(request, f"{provider.name} saved.")
            return redirect("org:sso")
    urls = {}
    if provider is not None:
        from django.conf import settings

        base = settings.SITE_URL.rstrip("/")
        urls = {
            "Redirect URI (OIDC)": base + reverse("sso:oidc_callback", args=[provider.slug]),
            "ACS URL (SAML)": base + reverse("sso:saml_acs", args=[provider.slug]),
            "SP metadata (SAML)": base + reverse("sso:saml_metadata", args=[provider.slug]),
        }
    return render(
        request,
        "org/provider_form.html",
        {"form": form, "provider": provider, "urls": urls, "tabs": _tabs("sso")},
    )


@access(Cap.MANAGE_USERS)
def scim_issue(request: HttpRequest) -> HttpResponse:
    _post_only(request)
    try:
        token, raw = svc.issue_scim_token(
            user=request.user,
            name=request.POST.get("name", ""),
            days=int(request.POST.get("days", "365") or 365),
            role=request.POST.get("role", Role.VIEWER),
        )
    except (svc.AdminError, ValueError) as exc:
        messages.error(request, str(exc))
        return redirect("org:sso")
    response = render(
        request, "org/scim_token.html", {"token": token, "raw": raw, "tabs": _tabs("sso")}
    )
    response["Cache-Control"] = "no-store"
    return response


@access(Cap.MANAGE_USERS)
def scim_revoke(request: HttpRequest, pk: int) -> HttpResponse:
    from threatledger.scim.models import ScimToken

    _post_only(request)
    token = get_object_or_404(ScimToken, pk=pk, organisation=current_organisation(request.user))
    svc.revoke_scim_token(token, user=request.user)
    messages.success(request, "SCIM token revoked.")
    return redirect("org:sso")
