from __future__ import annotations

import re
from typing import Any

from django.utils import timezone
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.permissions import BasePermission
from rest_framework.throttling import SimpleRateThrottle

from .models import ScimToken

TOKEN_RE = re.compile(r"^scim_([0-9a-f]{8})_[A-Za-z0-9_-]{20,}$")
GENERIC = "Invalid or expired token."


class ScimClient:
    """The authenticated principal for a SCIM request (not a user; has no capabilities)."""

    is_authenticated = True
    is_active = True
    is_superuser = False
    pk = None

    def __init__(self, token: ScimToken) -> None:
        self.token = token

    def __str__(self) -> str:
        return f"scim:{self.token.name}"

    def get_username(self) -> str:
        return str(self)


class ScimAuthentication(BaseAuthentication):
    def authenticate(self, request: Any) -> tuple[ScimClient, ScimToken] | None:
        parts = get_authorization_header(request).split()
        if not parts or parts[0].lower() != b"bearer" or len(parts) != 2:
            raise exceptions.AuthenticationFailed(GENERIC)
        try:
            raw = parts[1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise exceptions.AuthenticationFailed(GENERIC) from exc
        m = TOKEN_RE.match(raw)
        token = (
            ScimToken.objects.select_related("organisation").filter(prefix=m.group(1)).first()
            if m
            else None
        )
        if token is None or not token.matches(raw) or not token.is_active:
            raise exceptions.AuthenticationFailed(GENERIC)
        ScimToken.objects.filter(pk=token.pk).update(last_used_at=timezone.now())
        return ScimClient(token), token

    def authenticate_header(self, request: Any) -> str:
        return 'Bearer realm="scim"'


class IsScimClient(BasePermission):
    def has_permission(self, request: Any, view: Any) -> bool:
        return isinstance(request.auth, ScimToken)


class ScimThrottle(SimpleRateThrottle):
    rate = "1200/hour"
    scope = "scim"

    def get_cache_key(self, request: Any, view: Any) -> str | None:
        if isinstance(request.auth, ScimToken):
            return f"throttle_scim_{request.auth.pk}"
        return None
