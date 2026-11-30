from __future__ import annotations

from django.contrib.auth.models import AbstractUser
from django.db import models

from threatledger.org.models import BusinessUnit, Organisation

from .roles import Role


class User(AbstractUser):
    email = models.EmailField("email address", unique=True)
    mfa_enabled = models.BooleanField(default=False)
    scim_external_id = models.CharField(max_length=200, blank=True, db_index=True)

    class Meta:
        ordering = ["username"]

    def __str__(self) -> str:
        return self.get_full_name() or self.username


class Membership(models.Model):
    """A user's role in an organisation, optionally scoped to business units."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="memberships")
    organisation = models.ForeignKey(
        Organisation, on_delete=models.CASCADE, related_name="memberships"
    )
    role = models.CharField(max_length=32, choices=Role.choices, default=Role.VIEWER)
    business_units = models.ManyToManyField(BusinessUnit, blank=True, related_name="members")
    custom_role = models.ForeignKey(
        "CustomRole",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="members",
        help_text="If set, replaces the built-in role's capabilities.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["organisation", "user"]
        constraints = [
            models.UniqueConstraint(fields=["user", "organisation"], name="uniq_membership")
        ]

    def __str__(self) -> str:
        return f"{self.user} — {self.get_role_display()} @ {self.organisation}"


# ----------------------------------------------------------------------------- SSO (Phase 15)
class IdentityProvider(models.Model):
    """An OIDC or SAML 2.0 identity provider. Secrets are never stored here: the OIDC client
    secret is read from the environment variable (or ``<NAME>_FILE``) named in
    ``client_secret_env``."""

    class Kind(models.TextChoices):
        OIDC = "oidc", "OpenID Connect"
        SAML = "saml", "SAML 2.0"

    organisation = models.ForeignKey(
        Organisation, on_delete=models.CASCADE, related_name="identity_providers"
    )
    slug = models.SlugField(max_length=40, unique=True, help_text="Used in the callback URLs.")
    name = models.CharField(max_length=100, help_text="Shown on the sign-in button.")
    kind = models.CharField(max_length=8, choices=Kind.choices)
    enabled = models.BooleanField(default=False)
    # OpenID Connect
    issuer = models.URLField(
        max_length=300, blank=True, help_text="Issuer URL; discovery is read from it."
    )
    client_id = models.CharField(max_length=300, blank=True)
    client_secret_env = models.CharField(
        max_length=100,
        blank=True,
        help_text="Name of the environment variable holding the client secret (must start "
        "with OIDC_).",
    )
    scopes = models.CharField(max_length=200, default="openid email profile")
    # SAML 2.0
    idp_metadata_xml = models.TextField(
        "IdP metadata (XML)", blank=True, help_text="Paste the identity provider's metadata."
    )
    # Common
    email_attribute = models.CharField(max_length=200, default="email")
    name_attribute = models.CharField(max_length=200, default="name", blank=True)
    groups_attribute = models.CharField(max_length=200, default="groups", blank=True)
    allowed_domains = models.CharField(
        max_length=300,
        blank=True,
        help_text="Comma-separated email domains allowed to sign in (empty = any).",
    )
    auto_provision = models.BooleanField(
        default=False, help_text="Create an account on first sign-in (needs a default role)."
    )
    default_role = models.CharField(max_length=32, choices=Role.choices, blank=True)
    role_mapping = models.JSONField(
        default=dict, blank=True, help_text='IdP group → role, e.g. {"grc-auditors": "auditor"}.'
    )
    trust_idp_mfa = models.BooleanField(
        default=True,
        help_text="The identity provider enforces MFA, so ThreatLedger does not ask again.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_kind_display()})"

    def domains(self) -> set[str]:
        return {d.strip().lower().lstrip("@") for d in self.allowed_domains.split(",") if d.strip()}


class ExternalIdentity(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="external_identities")
    provider = models.ForeignKey(IdentityProvider, on_delete=models.CASCADE, related_name="+")
    subject = models.CharField(max_length=300)
    email = models.EmailField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["provider", "subject"], name="uniq_external_subject")
        ]

    def __str__(self) -> str:
        return f"{self.user} @ {self.provider.slug}"


# ----------------------------------------------------------------------------- security keys
class SecurityKey(models.Model):
    """A WebAuthn credential (FIDO2 security key or platform passkey) used as a second factor."""

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="security_keys")
    name = models.CharField(max_length=100)
    credential_id = models.CharField(max_length=1024, unique=True)  # base64url
    public_key = models.TextField()  # base64url COSE key
    sign_count = models.PositiveBigIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    AUDIT_EXCLUDE = ("public_key",)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.name} ({self.user})"


# ----------------------------------------------------------------------------- custom roles
class CustomRole(models.Model):
    """An organisation-defined role: a named set of capabilities. A membership with a custom
    role gets exactly these capabilities instead of its built-in role's."""

    organisation = models.ForeignKey(
        Organisation, on_delete=models.CASCADE, related_name="custom_roles"
    )
    name = models.CharField(max_length=100)
    description = models.CharField(max_length=300, blank=True)
    capabilities = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["organisation", "name"], name="uniq_custom_role_name")
        ]

    def __str__(self) -> str:
        return self.name
