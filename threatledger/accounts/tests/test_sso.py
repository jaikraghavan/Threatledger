"""Single sign-on: account matching rules and the OIDC code flow against a mocked IdP.

The IdP is simulated in-process: discovery, JWKS and the token endpoint are mocked at the
``requests`` boundary and ID tokens are signed with a freshly generated RSA key, so the real
signature, issuer, audience, expiry and nonce checks all run.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from django.core.cache import cache
from django.test import Client
from django.urls import reverse
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

from threatledger.accounts.models import ExternalIdentity, IdentityProvider, Membership, User
from threatledger.accounts.roles import Role
from threatledger.accounts.sso import (
    SSO_SESSION_FLAG,
    Identity,
    SsoError,
    mapped_role,
    resolve_user,
)
from threatledger.audit.models import Action, AuditEvent

ISSUER = "https://idp.example.test"
CLIENT_ID = "threatledger"
SECRET_ENV = "OIDC_TEST_SECRET"


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def provider(org) -> IdentityProvider:
    return IdentityProvider.objects.create(
        organisation=org,
        slug="corp",
        name="Corp SSO",
        kind=IdentityProvider.Kind.OIDC,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret_env=SECRET_ENV,
        allowed_domains="example.com",
        role_mapping={"grc-admins": "admin", "grc-auditors": "auditor"},
    )


# ----------------------------------------------------------------------------- account rules
def test_mapped_role_picks_highest_priority(provider):
    assert mapped_role(provider, ["grc-auditors", "grc-admins"]) == Role.ADMIN
    assert mapped_role(provider, ["unknown"]) is None


def test_existing_user_matched_by_email_and_linked(provider, make_user):
    user = make_user(Role.VIEWER, username="ann")
    got = resolve_user(provider, Identity(subject="s-1", email="ANN@example.com"))
    assert got == user
    assert ExternalIdentity.objects.get(provider=provider, subject="s-1").user == user
    # Later sign-ins use the link even if the IdP email changes.
    got = resolve_user(provider, Identity(subject="s-1", email="ann.new@example.com"))
    assert got == user


def test_unknown_user_refused_without_auto_provision(provider):
    with pytest.raises(SsoError, match="don't have an account"):
        resolve_user(provider, Identity(subject="s-2", email="new@example.com"))
    assert not User.objects.filter(email="new@example.com").exists()


def test_auto_provision_uses_group_mapping_then_default_role(provider):
    provider.auto_provision = True
    provider.save()
    # No mapped group and no default role: refused.
    with pytest.raises(SsoError):
        resolve_user(provider, Identity(subject="s-3", email="x@example.com"))
    u = resolve_user(
        provider,
        Identity(subject="s-3", email="x@example.com", name="Xena Q", groups=["grc-auditors"]),
    )
    assert Membership.objects.get(user=u).role == Role.AUDITOR
    assert not u.has_usable_password()
    assert (u.first_name, u.last_name) == ("Xena", "Q")
    provider.default_role = Role.VIEWER
    provider.save()
    v = resolve_user(provider, Identity(subject="s-4", email="y@example.com"))
    assert Membership.objects.get(user=v).role == Role.VIEWER


def test_domain_restriction(provider):
    with pytest.raises(SsoError, match="domain"):
        resolve_user(provider, Identity(subject="s-5", email="eve@evil.test"))


def test_groups_sync_role_on_each_login(provider, make_user):
    user = make_user(Role.VIEWER, username="bob")
    resolve_user(provider, Identity(subject="s-6", email="bob@example.com", groups=["grc-admins"]))
    assert Membership.objects.get(user=user).role == Role.ADMIN
    # Groups that map to nothing leave the role alone.
    resolve_user(provider, Identity(subject="s-6", email="bob@example.com", groups=["other"]))
    assert Membership.objects.get(user=user).role == Role.ADMIN


def test_inactive_and_superuser_accounts_refused(provider, make_user):
    user = make_user(Role.VIEWER, username="carl")
    user.is_active = False
    user.save()
    with pytest.raises(SsoError, match="deactivated"):
        resolve_user(provider, Identity(subject="s-7", email="carl@example.com"))
    User.objects.create_superuser("root", "root@example.com", "x-very-long-password-1")
    with pytest.raises(SsoError, match="cannot use single sign-on"):
        resolve_user(provider, Identity(subject="s-8", email="root@example.com"))


def test_missing_subject_or_email(provider):
    with pytest.raises(SsoError):
        resolve_user(provider, Identity(subject="", email="a@example.com"))
    with pytest.raises(SsoError):
        resolve_user(provider, Identity(subject="s", email=""))


# ----------------------------------------------------------------------------- OIDC flow
class _Resp:
    def __init__(self, data: Any, status: int = 200) -> None:
        self._data, self.status_code = data, status
        self.content = b"x"

    def json(self) -> Any:
        return self._data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(str(self.status_code))


class FakeIdP:
    def __init__(self) -> None:
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
        self.token_requests: list[dict[str, Any]] = []
        self.claims_override: dict[str, Any] = {}
        self.sign_with: RSAKey | None = None
        self.nonce = ""

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
        }

    def get(self, url: str, **kwargs: Any) -> _Resp:
        if url.endswith("/.well-known/openid-configuration"):
            return _Resp(self.discovery())
        if url.endswith("/jwks"):
            return _Resp(KeySet([self.key]).as_dict(private=False))
        return _Resp({}, 404)

    def id_token(self) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-123",
            "email": "dana@example.com",
            "email_verified": True,
            "name": "Dana Scully",
            "groups": ["grc-auditors"],
            "iat": now,
            "exp": now + 300,
            "nonce": self.nonce,
        } | self.claims_override
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode({"alg": "RS256", "kid": "k1"}, claims, self.sign_with or self.key)

    def post(self, url: str, data: dict[str, Any], auth: tuple[str, str], **kw: Any) -> _Resp:
        self.token_requests.append({"url": url, "data": data, "auth": auth})
        return _Resp({"access_token": "at", "id_token": self.id_token()})


@pytest.fixture
def idp(monkeypatch) -> FakeIdP:
    fake = FakeIdP()
    monkeypatch.setenv(SECRET_ENV, "s3cret-from-env")
    monkeypatch.setattr("threatledger.accounts.oidc.requests.get", fake.get)
    monkeypatch.setattr("threatledger.accounts.oidc.requests.post", fake.post)
    return fake


def _start(client: Client, idp: FakeIdP, next_url: str = "/risks/") -> dict[str, str]:
    resp = client.get(reverse("sso:start", args=["corp"]), {"next": next_url})
    assert resp.status_code == 302
    url = urlparse(resp["Location"])
    assert f"{url.scheme}://{url.netloc}{url.path}" == f"{ISSUER}/authorize"
    q = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert q["code_challenge_method"] == "S256" and q["code_challenge"]
    assert q["client_id"] == CLIENT_ID and "openid" in q["scope"]
    idp.nonce = q["nonce"]
    return q


def test_oidc_login_end_to_end(provider, idp, make_user):
    user = make_user(Role.VIEWER, username="dana")
    c = Client()
    q = _start(c, idp)
    resp = c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": q["state"]})
    assert resp.status_code == 302 and resp["Location"] == "/risks/"
    assert int(c.session["_auth_user_id"]) == user.pk
    assert c.session[SSO_SESSION_FLAG] == "corp"
    # The token request used PKCE and the secret from the environment (HTTP basic auth).
    req = idp.token_requests[0]
    assert req["data"]["code_verifier"] and req["auth"] == (CLIENT_ID, "s3cret-from-env")
    assert Membership.objects.get(user=user).role == Role.AUDITOR  # synced from groups
    assert AuditEvent.objects.filter(action=Action.LOGIN, actor=user).exists()
    # The app is usable straight away: the IdP's MFA is trusted.
    assert c.get(reverse("risks:list")).status_code == 200


def test_oidc_next_url_must_be_local(provider, idp, make_user):
    make_user(Role.VIEWER, username="dana")
    c = Client()
    q = _start(c, idp, next_url="https://evil.test/")
    resp = c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": q["state"]})
    assert resp["Location"] == "/"


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"aud": "someone-else"}, "could not be verified"),
        ({"iss": "https://other.test"}, "could not be verified"),
        ({"exp": int(time.time()) - 3600}, "could not be verified"),
        ({"nonce": "wrong"}, "could not be verified"),
        ({"email_verified": False}, "not verified"),
    ],
)
def test_oidc_rejects_bad_tokens(provider, idp, make_user, override, message):
    make_user(Role.VIEWER, username="dana")
    idp.claims_override = override
    c = Client()
    q = _start(c, idp)
    resp = c.get(
        reverse("sso:oidc_callback", args=["corp"]),
        {"code": "abc", "state": q["state"]},
        follow=True,
    )
    assert "_auth_user_id" not in c.session
    assert message in resp.content.decode()
    assert AuditEvent.objects.filter(action=Action.LOGIN_FAILED).exists()


def test_oidc_rejects_token_signed_by_another_key(provider, idp, make_user):
    make_user(Role.VIEWER, username="dana")
    idp.sign_with = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    c = Client()
    q = _start(c, idp)
    c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": q["state"]})
    assert "_auth_user_id" not in c.session


def test_oidc_state_mismatch_and_replay(provider, idp, make_user):
    make_user(Role.VIEWER, username="dana")
    c = Client()
    q = _start(c, idp)
    c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": "forged"})
    assert "_auth_user_id" not in c.session
    # The pending login was consumed by the failed attempt, so the real state no longer works.
    c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": q["state"]})
    assert "_auth_user_id" not in c.session
    assert idp.token_requests == []


def test_oidc_missing_secret_fails_closed(provider, idp, make_user, monkeypatch):
    make_user(Role.VIEWER, username="dana")
    monkeypatch.delenv(SECRET_ENV)
    c = Client()
    q = _start(c, idp)
    resp = c.get(
        reverse("sso:oidc_callback", args=["corp"]),
        {"code": "abc", "state": q["state"]},
        follow=True,
    )
    assert "client secret missing" in resp.content.decode()
    assert "_auth_user_id" not in c.session


def test_oidc_discovery_issuer_mismatch(provider, idp, monkeypatch):
    monkeypatch.setattr(idp, "discovery", lambda: {"issuer": "https://other.test"})
    resp = Client().get(reverse("sso:start", args=["corp"]), follow=True)
    assert "does not match" in resp.content.decode()


def test_disabled_provider_is_404(provider, idp):
    provider.enabled = False
    provider.save()
    assert Client().get(reverse("sso:start", args=["corp"])).status_code == 404


def test_login_page_lists_enabled_providers(provider):
    body = Client().get(reverse("accounts:login")).content.decode()
    assert "Corp SSO" in body and reverse("sso:start", args=["corp"]) in body


def test_sso_start_is_rate_limited(provider, idp, settings):
    c = Client()
    for _ in range(60):
        c.get(reverse("sso:start", args=["corp"]))
    assert c.get(reverse("sso:start", args=["corp"])).status_code == 429


def test_saml_without_xmlsec_fails_closed(org, settings, monkeypatch):
    settings.XMLSEC_BINARY = None
    monkeypatch.setattr("threatledger.accounts.saml.shutil.which", lambda name: None)
    IdentityProvider.objects.create(
        organisation=org, slug="adfs", name="ADFS", kind=IdentityProvider.Kind.SAML, enabled=True
    )
    resp = Client().get(reverse("sso:saml_metadata", args=["adfs"]))
    assert resp.status_code == 503 and b"xmlsec1" in resp.content
    resp = Client().get(reverse("sso:start", args=["adfs"]), follow=True)
    assert "xmlsec1 is not installed" in resp.content.decode()
    assert "_auth_user_id" not in resp.client.session
    resp = Client().post(reverse("sso:saml_acs", args=["adfs"]), {"SAMLResponse": "eA=="})
    assert resp.status_code == 302 and "_auth_user_id" not in resp.client.session


def test_oidc_never_reads_non_oidc_variables(provider, idp, make_user, monkeypatch):
    """Even if a row were edited directly, deployment secrets are never sent to an IdP."""
    make_user(Role.VIEWER, username="dana")
    monkeypatch.setenv("DJANGO_SECRET_KEY", "deployment-secret")
    IdentityProvider.objects.filter(pk=provider.pk).update(client_secret_env="DJANGO_SECRET_KEY")
    c = Client()
    q = _start(c, idp)
    c.get(reverse("sso:oidc_callback", args=["corp"]), {"code": "abc", "state": q["state"]})
    assert idp.token_requests == []
    assert "_auth_user_id" not in c.session
