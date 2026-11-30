"""SCIM provisioning tokens: random secrets stored only as SHA-256, scoped to an organisation."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone

from threatledger.accounts.roles import Role
from threatledger.org.models import Organisation

PREFIX_LEN = 8


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


class ScimToken(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name="+")
    name = models.CharField(max_length=100)
    prefix = models.CharField(max_length=PREFIX_LEN, unique=True)
    token_hash = models.CharField(max_length=64)
    default_role = models.CharField(
        max_length=32,
        choices=Role.choices,
        default=Role.VIEWER,
        help_text="Role for users created through SCIM until a group assigns another.",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    AUDIT_EXCLUDE = ("token_hash",)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.name} (scim_{self.prefix}_…)"

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and self.expires_at > timezone.now()

    def matches(self, raw: str) -> bool:
        return hmac.compare_digest(self.token_hash, hash_token(raw))

    @classmethod
    def issue(
        cls, *, organisation: Organisation, user: object, name: str, days: int, role: str
    ) -> tuple[ScimToken, str]:
        while True:
            prefix = secrets.token_hex(PREFIX_LEN // 2)
            if not cls.objects.filter(prefix=prefix).exists():
                break
        raw = f"scim_{prefix}_{secrets.token_urlsafe(32)}"
        token = cls.objects.create(
            organisation=organisation,
            name=name[:100],
            prefix=prefix,
            token_hash=hash_token(raw),
            default_role=role,
            created_by=user,
            expires_at=timezone.now() + timedelta(days=days),
        )
        return token, raw
