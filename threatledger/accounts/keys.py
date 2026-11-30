"""Security keys (WebAuthn / FIDO2) as a second factor, with py_webauthn.

Challenges are single-use and kept in the session; the relying-party ID and origin come from
``SITE_URL`` (override the ID with ``WEBAUTHN_RP_ID``). Sign counters are checked to detect
cloned authenticators.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from threatledger.audit.models import Action
from threatledger.audit.services import record

from .models import SecurityKey

REG_CHALLENGE = "_tl_webauthn_reg"
AUTH_CHALLENGE = "_tl_webauthn_auth"
MAX_KEYS = 10


class SecurityKeyError(ValueError):
    """A security-key operation failed (message is safe to show)."""


def rp_id() -> str:
    return getattr(settings, "WEBAUTHN_RP_ID", "") or (urlparse(settings.SITE_URL).hostname or "")


def origin() -> str:
    u = urlparse(settings.SITE_URL)
    return f"{u.scheme}://{u.netloc}"


def _descriptors(user: Any) -> list[PublicKeyCredentialDescriptor]:
    return [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(k.credential_id))
        for k in SecurityKey.objects.filter(user=user)
    ]


def registration_options(request: Any) -> str:
    user = request.user
    opts = generate_registration_options(
        rp_id=rp_id(),
        rp_name="ThreatLedger",
        user_id=str(user.pk).encode(),
        user_name=user.get_username(),
        user_display_name=str(user),
        exclude_credentials=_descriptors(user),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    request.session[REG_CHALLENGE] = bytes_to_base64url(opts.challenge)
    return options_to_json(opts)


@transaction.atomic
def register(request: Any, credential: str, name: str) -> SecurityKey:
    user = request.user
    challenge = request.session.pop(REG_CHALLENGE, None)
    if not challenge:
        raise SecurityKeyError("Registration expired. Try again.")
    if SecurityKey.objects.filter(user=user).count() >= MAX_KEYS:
        raise SecurityKeyError(f"You can register at most {MAX_KEYS} security keys.")
    try:
        v = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_origin=origin(),
            expected_rp_id=rp_id(),
            require_user_verification=False,
        )
    except (InvalidRegistrationResponse, ValueError, KeyError) as exc:
        raise SecurityKeyError("The security key response could not be verified.") from exc
    try:
        transports = json.loads(credential).get("response", {}).get("transports", [])
    except (ValueError, AttributeError):
        transports = []
    key = SecurityKey.objects.create(
        user=user,
        name=(name.strip() or "Security key")[:100],
        credential_id=bytes_to_base64url(v.credential_id),
        public_key=bytes_to_base64url(v.credential_public_key),
        sign_count=v.sign_count,
        transports=[str(t) for t in transports][:5] if isinstance(transports, list) else [],
    )
    record(Action.UPDATE, user, actor=user, changes={"security_key_added": [None, key.name]})
    return key


def authentication_options(request: Any) -> str:
    descriptors = _descriptors(request.user)
    if not descriptors:
        raise SecurityKeyError("You have no security keys.")
    opts = generate_authentication_options(
        rp_id=rp_id(),
        allow_credentials=descriptors,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    request.session[AUTH_CHALLENGE] = bytes_to_base64url(opts.challenge)
    return options_to_json(opts)


class _VerificationFailed(SecurityKeyError):
    pass


def authenticate(request: Any, credential: str) -> SecurityKey:
    """Verify an assertion; on success mark the session as having passed MFA.

    A failed verification is audited after the transaction rolls back, so it is kept."""
    try:
        return _authenticate(request, credential)
    except _VerificationFailed:
        user = request.user
        record(Action.LOGIN_FAILED, user, actor=user, changes={"factor": [None, "security_key"]})
        raise


@transaction.atomic
def _authenticate(request: Any, credential: str) -> SecurityKey:
    from .mfa import KEY_VERIFIED_FLAG

    user = request.user
    challenge = request.session.pop(AUTH_CHALLENGE, None)
    if not challenge:
        raise SecurityKeyError("Verification expired. Try again.")
    try:
        cred_id = str(json.loads(credential)["id"])
    except (ValueError, KeyError, TypeError) as exc:
        raise SecurityKeyError("Malformed security key response.") from exc
    key = SecurityKey.objects.select_for_update().filter(user=user, credential_id=cred_id).first()
    if key is None:
        raise SecurityKeyError("This security key is not registered to your account.")
    try:
        v = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id(),
            expected_origin=origin(),
            credential_public_key=base64url_to_bytes(key.public_key),
            credential_current_sign_count=key.sign_count,
            require_user_verification=False,
        )
    except (InvalidAuthenticationResponse, ValueError) as exc:
        raise _VerificationFailed("The security key could not be verified.") from exc
    key.sign_count = v.new_sign_count
    key.last_used_at = timezone.now()
    key.save(update_fields=["sign_count", "last_used_at"])
    request.session[KEY_VERIFIED_FLAG] = True
    record(Action.LOGIN, user, actor=user, changes={"factor": [None, "security_key"]})
    return key


@transaction.atomic
def remove(user: Any, key: SecurityKey) -> None:
    if key.user_id != user.pk:
        raise SecurityKeyError("Not your security key.")
    name = key.name
    key.delete()
    record(Action.UPDATE, user, actor=user, changes={"security_key_removed": [name, None]})
