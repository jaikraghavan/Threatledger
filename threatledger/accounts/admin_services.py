"""In-app user administration (MANAGE_USERS): memberships, custom roles, SSO providers and SCIM
tokens. Every change is audited. The Django admin stays superuser-only break-glass."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import ProtectedError

from threatledger.audit.models import Action
from threatledger.audit.services import diff, record, snapshot

from .models import CustomRole, IdentityProvider, Membership, User
from .permissions import can, clear_role_cache, current_organisation
from .roles import Cap, Role


class AdminError(ValueError):
    """A rule was violated (shown to the user)."""


def _require(user: Any) -> None:
    if not can(user, Cap.MANAGE_USERS):
        raise AdminError("Only administrators can manage users.")


def members(user: Any) -> Any:
    org = current_organisation(user)
    return (
        Membership.objects.filter(organisation=org)
        .select_related("user", "custom_role")
        .prefetch_related("business_units")
        .order_by("user__username")
    )


@transaction.atomic
def set_membership(
    membership: Membership,
    *,
    user: Any,
    role: str,
    custom_role: CustomRole | None,
    business_units: Any,
) -> Membership:
    _require(user)
    if membership.user_id == user.pk and (role != membership.role or custom_role is not None):
        raise AdminError("You cannot change your own role.")
    if membership.user.is_superuser:
        raise AdminError("Superusers are managed in the Django admin only.")
    if role not in Role.values:
        raise AdminError("Unknown role.")
    if custom_role is not None and custom_role.organisation_id != membership.organisation_id:
        raise AdminError("Unknown custom role.")
    units = list(business_units)
    if any(b.organisation_id != membership.organisation_id for b in units):
        raise AdminError("Unknown business unit.")
    before = {
        "role": membership.role,
        "custom_role": membership.custom_role.name if membership.custom_role else None,
        "business_units": sorted(b.name for b in membership.business_units.all()),
    }
    membership.role = role
    membership.custom_role = custom_role
    membership.save(update_fields=["role", "custom_role"])
    membership.business_units.set(units)
    after = {
        "role": role,
        "custom_role": custom_role.name if custom_role else None,
        "business_units": sorted(b.name for b in units),
    }
    changes = diff(before, after)
    if changes:
        record(Action.UPDATE, membership.user, actor=user, changes=changes)
    clear_role_cache(membership.user)
    return membership


@transaction.atomic
def set_active(target: User, *, user: Any, active: bool) -> User:
    _require(user)
    if target.pk == user.pk:
        raise AdminError("You cannot deactivate yourself.")
    if target.is_superuser:
        raise AdminError("Superusers are managed in the Django admin only.")
    if target.is_active != active:
        target.is_active = active
        target.save(update_fields=["is_active"])
        record(Action.UPDATE, target, actor=user, changes={"is_active": [not active, active]})
    return target


# ----------------------------------------------------------------------------- custom roles
@transaction.atomic
def save_role(
    role: CustomRole | None, *, user: Any, name: str, description: str, caps: list[str]
) -> CustomRole:
    _require(user)
    valid = set(Cap)
    caps = sorted({c for c in caps if c in valid})
    if not caps:
        raise ValidationError({"capabilities": "Choose at least one capability."})
    org = current_organisation(user)
    before = snapshot(role) if role else {}
    if role is None:
        role = CustomRole(organisation=org)
    role.name, role.description, role.capabilities = name.strip()[:100], description[:300], caps
    clash = CustomRole.objects.filter(organisation=org, name__iexact=role.name)
    if clash.exclude(pk=role.pk).exists():
        raise ValidationError({"name": "A custom role with this name already exists."})
    role.full_clean(exclude=["organisation"])
    role.save()
    for m in role.members.select_related("user"):
        clear_role_cache(m.user)
    record(
        Action.UPDATE if before else Action.CREATE,
        role,
        actor=user,
        changes=diff(before, snapshot(role)),
    )
    return role


@transaction.atomic
def delete_role(role: CustomRole, *, user: Any) -> None:
    _require(user)
    label = role.name
    try:
        role.delete()
    except ProtectedError as exc:
        raise AdminError("Remove this role from its members first.") from exc
    record(Action.DELETE, actor=user, object_type="accounts.customrole", object_repr=label)


# ----------------------------------------------------------------------------- SSO providers
PROVIDER_FIELDS = (
    "slug",
    "name",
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
    "role_mapping",
    "trust_idp_mfa",
)


@transaction.atomic
def save_provider(
    provider: IdentityProvider | None, *, user: Any, data: dict[str, Any]
) -> IdentityProvider:
    _require(user)
    org = current_organisation(user)
    before = snapshot(provider) if provider else {}
    if provider is None:
        provider = IdentityProvider(organisation=org)
    for key, value in data.items():
        if key in PROVIDER_FIELDS:
            setattr(provider, key, value)
    _check_provider(provider)
    provider.full_clean(exclude=["organisation"])
    provider.save()
    changes = diff(before, snapshot(provider))
    changes.pop("idp_metadata_xml", None)  # long; its change is noted below
    if before and before.get("idp_metadata_xml") != provider.idp_metadata_xml:
        changes["idp_metadata"] = [None, "replaced"]
    record(Action.UPDATE if before else Action.CREATE, provider, actor=user, changes=changes)
    return provider


def _check_provider(p: IdentityProvider) -> None:
    errors: dict[str, str] = {}
    if p.kind == IdentityProvider.Kind.OIDC:
        if not p.issuer:
            errors["issuer"] = "Required for OpenID Connect."
        if not p.client_id:
            errors["client_id"] = "Required for OpenID Connect."
        from threatledger.core.secrets import OIDC_SECRET_RE

        if not OIDC_SECRET_RE.match(p.client_secret_env or ""):
            env_help = "An environment variable name starting with OIDC_, e.g. OIDC_OKTA_SECRET."
            errors["client_secret_env"] = env_help
        if "openid" not in p.scopes.split():
            errors["scopes"] = "Must include openid."
    elif p.kind == IdentityProvider.Kind.SAML and p.enabled and not p.idp_metadata_xml.strip():
        errors["idp_metadata_xml"] = "Paste the IdP metadata before enabling."
    if p.auto_provision and not p.default_role and not p.role_mapping:
        errors["default_role"] = "Auto-provisioning needs a default role or a role mapping."
    if not isinstance(p.role_mapping, dict) or any(
        str(v) not in Role.values for v in (p.role_mapping or {}).values()
    ):
        errors["role_mapping"] = 'A JSON object of group → role, e.g. {"grc-admins": "admin"}.'
    if errors:
        raise ValidationError(errors)


def secret_configured(provider: IdentityProvider) -> bool:
    from threatledger.core.secrets import OIDC_SECRET_RE, env_secret

    name = provider.client_secret_env or ""
    return bool(OIDC_SECRET_RE.match(name) and env_secret(name))


# ----------------------------------------------------------------------------- SCIM tokens
@transaction.atomic
def issue_scim_token(*, user: Any, name: str, days: int, role: str) -> tuple[Any, str]:
    _require(user)
    from threatledger.scim.models import ScimToken

    if not 1 <= days <= 730:
        raise AdminError("Tokens last between 1 and 730 days.")
    if role not in Role.values or role == Role.ADMIN:
        raise AdminError("Choose a default role other than Admin.")
    token, raw = ScimToken.issue(
        organisation=current_organisation(user),
        user=user,
        name=name or "SCIM",
        days=days,
        role=role,
    )
    record(Action.CREATE, token, actor=user, changes={"name": [None, token.name]})
    return token, raw


@transaction.atomic
def revoke_scim_token(token: Any, *, user: Any) -> None:
    from django.utils import timezone

    _require(user)
    if token.revoked_at is None:
        token.revoked_at = timezone.now()
        token.save(update_fields=["revoked_at"])
        record(Action.UPDATE, token, actor=user, changes={"revoked": [False, True]})
