"""Single sign-on: account matching, just-in-time provisioning, role mapping and login.

Protocol handling lives in ``oidc.py`` and ``saml.py``; both end in ``complete_login()`` with a
verified identity (subject, email, name, groups).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from django.contrib.auth import login
from django.db import transaction
from django.utils import timezone

from threatledger.audit.models import Action
from threatledger.audit.services import record

from .models import ExternalIdentity, IdentityProvider, Membership, User
from .roles import Role

SSO_SESSION_FLAG = "_tl_sso"  # provider slug; set when the IdP's MFA is trusted
ROLE_PRIORITY = [Role.ADMIN, Role.RISK_MANAGER, Role.CONTROL_OWNER, Role.AUDITOR, Role.VIEWER]


class SsoError(ValueError):
    """Sign-in refused (message is safe to show)."""


@dataclass
class Identity:
    subject: str
    email: str
    name: str = ""
    groups: list[str] = field(default_factory=list)


def _domain_ok(provider: IdentityProvider, email: str) -> bool:
    domains = provider.domains()
    return not domains or email.rsplit("@", 1)[-1].lower() in domains


def mapped_role(provider: IdentityProvider, groups: list[str]) -> Role | None:
    mapping = {str(k): str(v) for k, v in (provider.role_mapping or {}).items()}
    roles = {Role(mapping[g]) for g in groups if mapping.get(g) in Role.values}
    return next((r for r in ROLE_PRIORITY if r in roles), None)


def _unique_username(email: str) -> str:
    base = re.sub(r"[^\w.@+-]", "", email.split("@", 1)[0])[:140] or "user"
    candidate, n = base, 2
    while User.objects.filter(username__iexact=candidate).exists():
        candidate, n = f"{base}{n}", n + 1
    return candidate


@transaction.atomic
def resolve_user(provider: IdentityProvider, ident: Identity) -> User:
    if not ident.subject:
        raise SsoError("The identity provider did not send a subject.")
    email = ident.email.strip().lower()
    if not email or "@" not in email:
        raise SsoError("The identity provider did not send an email address.")
    if not _domain_ok(provider, email):
        raise SsoError("Your email domain is not allowed to sign in here.")
    link = (
        ExternalIdentity.objects.select_related("user")
        .filter(provider=provider, subject=ident.subject)
        .first()
    )
    user = link.user if link else User.objects.filter(email__iexact=email).first()
    created = False
    if user is None:
        role = mapped_role(provider, ident.groups) or (
            Role(provider.default_role) if provider.default_role else None
        )
        if not provider.auto_provision or role is None:
            raise SsoError("You don't have an account here yet. Ask an administrator.")
        first, _, last = ident.name.partition(" ")
        user = User.objects.create_user(
            username=_unique_username(email),
            email=email,
            first_name=first[:150],
            last_name=last[:150],
        )
        user.set_unusable_password()
        user.save(update_fields=["password"])
        Membership.objects.create(user=user, organisation=provider.organisation, role=role)
        created = True
        record(
            Action.CREATE,
            user,
            changes={"provisioned_by": [None, f"sso:{provider.slug}"], "role": [None, role]},
        )
    if not user.is_active:
        raise SsoError("Your account is deactivated.")
    if user.is_superuser:
        # Break-glass accounts sign in with password + MFA only, never through an IdP
        # whose email claims we do not control.
        raise SsoError("This account cannot use single sign-on.")
    if link is None:
        ExternalIdentity.objects.create(
            user=user, provider=provider, subject=ident.subject, email=email
        )
    else:
        ExternalIdentity.objects.filter(pk=link.pk).update(email=email)
    if not created:
        _sync_role(provider, user, ident.groups)
    return user


def _sync_role(provider: IdentityProvider, user: User, groups: list[str]) -> None:
    """When the IdP sends groups that map to a role, keep the membership role in step."""
    role = mapped_role(provider, groups)
    if role is None:
        return
    membership = Membership.objects.filter(user=user, organisation=provider.organisation).first()
    if membership is None:
        Membership.objects.create(user=user, organisation=provider.organisation, role=role)
        record(Action.UPDATE, user, changes={"role": [None, role], "via": [None, provider.slug]})
    elif membership.role != role:
        before = membership.role
        membership.role = role
        membership.save(update_fields=["role"])
        record(Action.UPDATE, user, changes={"role": [before, role], "via": [None, provider.slug]})


def complete_login(request: Any, provider: IdentityProvider, ident: Identity) -> User:
    user = resolve_user(provider, ident)
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    ExternalIdentity.objects.filter(provider=provider, subject=ident.subject).update(
        last_login_at=timezone.now()
    )
    if provider.trust_idp_mfa:
        request.session[SSO_SESSION_FLAG] = provider.slug
    record(Action.LOGIN, user, actor=user, changes={"sso": [None, provider.slug]})
    return user


def enabled_providers() -> list[IdentityProvider]:
    return list(IdentityProvider.objects.filter(enabled=True).order_by("name"))
