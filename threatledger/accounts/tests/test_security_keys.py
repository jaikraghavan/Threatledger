"""Security keys (WebAuthn) with a software authenticator: real P-256 keys and CBOR, so
py_webauthn's full verification (challenge, origin, RP ID hash, signature, counter) runs."""

from __future__ import annotations

import hashlib
import json
import os
import struct
from typing import Any

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import Client
from django.urls import reverse
from django_otp.plugins.otp_totp.models import TOTPDevice
from webauthn.helpers import bytes_to_base64url

from conftest import TEST_PASSWORD
from threatledger.accounts.models import SecurityKey
from threatledger.accounts.roles import Role
from threatledger.audit.models import Action, AuditEvent

ORIGIN = "http://localhost:8000"
RP_ID = "localhost"


def b64(data: bytes) -> str:
    return bytes_to_base64url(data)


class SoftKey:
    """Minimal FIDO2 authenticator: 'none' attestation, ES256, monotonically increasing counter."""

    def __init__(self, rp_id: str = RP_ID, origin: str = ORIGIN) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.counter = 0
        self.rp_id, self.origin = rp_id, origin

    def _cose(self) -> bytes:
        nums = self.private.public_key().public_numbers()
        return cbor2.dumps(
            {1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}
        )

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": False}
        ).encode()

    def create(self, options: dict[str, Any]) -> dict[str, Any]:
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        attested = bytes(16) + struct.pack(">H", len(self.cred_id)) + self.cred_id + self._cose()
        auth_data = rp_hash + bytes([0x41]) + struct.pack(">I", self.counter) + attested
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": b64(self.cred_id),
            "rawId": b64(self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(self._client_data("webauthn.create", options["challenge"])),
                "attestationObject": b64(att),
                "transports": ["usb"],
            },
            "clientExtensionResults": {},
        }

    def get(self, options: dict[str, Any], *, bump: int = 1) -> dict[str, Any]:
        self.counter += bump
        rp_hash = hashlib.sha256(self.rp_id.encode()).digest()
        auth_data = rp_hash + bytes([0x01]) + struct.pack(">I", self.counter)
        client_data = self._client_data("webauthn.get", options["challenge"])
        sig = self.private.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": b64(self.cred_id),
            "rawId": b64(self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(client_data),
                "authenticatorData": b64(auth_data),
                "signature": b64(sig),
                "userHandle": None,
            },
            "clientExtensionResults": {},
        }


def _post(c: Client, name: str, body: dict[str, Any]) -> Any:
    return c.post(reverse(name), json.dumps(body), content_type="application/json")


def _register(c: Client, key: SoftKey, name: str = "YubiKey") -> Any:
    opts = c.get(reverse("accounts:key_register_options")).json()
    assert opts["rp"]["id"] == RP_ID
    return _post(c, "accounts:key_register", {"credential": key.create(opts), "name": name})


@pytest.fixture(autouse=True)
def _site(settings):
    settings.SITE_URL = ORIGIN
    settings.WEBAUTHN_RP_ID = ""


@pytest.fixture
def viewer(make_user):
    return make_user(Role.VIEWER, username="val")


def _login(user) -> Client:
    c = Client()
    c.force_login(user)
    return c


def test_register_and_list(viewer):
    c, key = _login(viewer), SoftKey()
    resp = _register(c, key)
    assert resp.status_code == 200, resp.content
    stored = SecurityKey.objects.get(user=viewer)
    assert stored.name == "YubiKey" and stored.transports == ["usb"]
    assert stored.credential_id == b64(key.cred_id)
    assert "YubiKey" in c.get(reverse("accounts:security_keys")).content.decode()
    assert AuditEvent.objects.filter(object_id=str(viewer.pk), action=Action.UPDATE).exists()


def test_register_rejects_wrong_origin_and_reused_challenge(viewer):
    c = _login(viewer)
    opts = c.get(reverse("accounts:key_register_options")).json()
    evil = SoftKey(origin="https://evil.test")
    resp = _post(c, "accounts:key_register", {"credential": evil.create(opts), "name": "x"})
    assert resp.status_code == 400
    # The challenge was consumed: replaying a valid response for it fails too.
    good = SoftKey()
    resp = _post(c, "accounts:key_register", {"credential": good.create(opts), "name": "x"})
    assert resp.status_code == 400 and "expired" in resp.json()["error"]
    assert not SecurityKey.objects.exists()


def test_register_rejects_wrong_rp_id(viewer):
    c = _login(viewer)
    opts = c.get(reverse("accounts:key_register_options")).json()
    other = SoftKey(rp_id="evil.test")
    resp = _post(c, "accounts:key_register", {"credential": other.create(opts), "name": "x"})
    assert resp.status_code == 400


def _second_login(user) -> Client:
    """A fresh password login for a user who has MFA: the session is not yet verified."""
    c = Client()
    assert c.post(
        reverse("accounts:login"), {"username": user.username, "password": TEST_PASSWORD}
    ).status_code in (200, 302)
    return c


def test_key_is_a_second_factor_after_password_login(viewer):
    key = SoftKey()
    assert _register(_login(viewer), key).status_code == 200
    c = _second_login(viewer)
    # Not verified yet: the app redirects to the MFA page.
    resp = c.get(reverse("risks:list"))
    assert resp.status_code == 302 and reverse("accounts:mfa_verify") in resp["Location"]
    page = c.get(reverse("accounts:mfa_verify")).content.decode()
    assert 'data-webauthn="verify"' in page
    opts = c.get(reverse("accounts:key_auth_options")).json()
    assert opts["allowCredentials"][0]["id"] == b64(key.cred_id)
    resp = _post(c, "accounts:key_auth", {"credential": key.get(opts), "next": "/risks/"})
    assert resp.status_code == 200 and resp.json()["next"] == "/risks/"
    assert c.get(reverse("risks:list")).status_code == 200
    stored = SecurityKey.objects.get()
    assert stored.sign_count == 1 and stored.last_used_at is not None
    assert AuditEvent.objects.filter(action=Action.LOGIN, actor=viewer).exists()


def test_key_auth_rejects_cloned_counter_and_bad_signature(viewer):
    key = SoftKey()
    _register(_login(viewer), key)
    c = _second_login(viewer)
    opts = c.get(reverse("accounts:key_auth_options")).json()
    assert _post(c, "accounts:key_auth", {"credential": key.get(opts, bump=5)}).status_code == 200
    # A clone replaying a lower counter is refused.
    c2 = _second_login(viewer)
    opts = c2.get(reverse("accounts:key_auth_options")).json()
    key.counter = 1
    assert _post(c2, "accounts:key_auth", {"credential": key.get(opts, bump=0)}).status_code == 400
    # A different private key with the same credential id is refused.
    impostor = SoftKey()
    impostor.cred_id, impostor.counter = key.cred_id, 100
    opts = c2.get(reverse("accounts:key_auth_options")).json()
    assert _post(c2, "accounts:key_auth", {"credential": impostor.get(opts)}).status_code == 400
    assert c2.get(reverse("risks:list")).status_code == 302
    assert AuditEvent.objects.filter(action=Action.LOGIN_FAILED, actor=viewer).exists()


def test_key_of_another_user_is_refused(viewer, make_user):
    other = make_user(Role.VIEWER, username="otto")
    key = SoftKey()
    _register(_login(other), key)
    _register(_login(viewer), SoftKey())
    c = _second_login(viewer)
    opts = c.get(reverse("accounts:key_auth_options")).json()
    resp = _post(c, "accounts:key_auth", {"credential": key.get(opts)})
    assert resp.status_code == 400 and "not registered" in resp.json()["error"]


def test_unverified_session_cannot_register_a_new_key(viewer):
    """With a factor enrolled, a password-only session must not add another one."""
    _register(_login(viewer), SoftKey())
    c = _second_login(viewer)
    resp = c.get(reverse("accounts:key_register_options"))
    assert resp.status_code == 302 and reverse("accounts:mfa_verify") in resp["Location"]


def test_mfa_required_user_can_enrol_with_a_key(make_user, settings):
    settings.MFA_REQUIRED_ROLES = ["risk_manager"]
    user = make_user(Role.RISK_MANAGER, username="rita")
    c = _second_login(user)
    assert c.get(reverse("risks:list"))["Location"] == reverse("accounts:mfa_setup")
    assert c.get(reverse("accounts:security_keys")).status_code == 200
    assert _register(c, SoftKey()).status_code == 200
    assert c.get(reverse("risks:list")).status_code == 200


def test_remove_key(viewer):
    c = _login(viewer)
    _register(c, SoftKey())
    key = SecurityKey.objects.get()
    c.post(reverse("accounts:security_keys"), {"remove": key.pk})
    assert not SecurityKey.objects.exists()


def test_cannot_remove_someone_elses_key(viewer, make_user):
    other = make_user(Role.VIEWER, username="otto")
    _register(_login(other), SoftKey())
    key = SecurityKey.objects.get()
    resp = _login(viewer).post(reverse("accounts:security_keys"), {"remove": key.pk})
    assert resp.status_code == 404 and SecurityKey.objects.filter(pk=key.pk).exists()


def test_totp_users_also_see_the_code_form(viewer):
    assert _register(_login(viewer), SoftKey()).status_code == 200
    TOTPDevice.objects.create(user=viewer, name="app", confirmed=True)
    page = _second_login(viewer).get(reverse("accounts:mfa_verify")).content.decode()
    assert 'data-webauthn="verify"' in page and 'name="otp_token"' in page
