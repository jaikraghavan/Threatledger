"""OpenID Connect authorization-code flow with PKCE, state and nonce (authlib + joserfc)."""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlencode

import requests
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from django.conf import settings
from django.core.cache import cache
from django.urls import reverse
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from .models import IdentityProvider
from .sso import Identity, SsoError

TIMEOUT = 10
MAX_BYTES = 1024 * 1024
SESSION_KEY = "_tl_oidc"


def _get_json(url: str) -> dict[str, Any]:
    if not url.startswith("https://") and not settings.DEBUG:
        raise SsoError("Identity provider URLs must use HTTPS.")
    try:
        resp = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise SsoError("The identity provider could not be reached.") from exc
    if len(resp.content) > MAX_BYTES:
        raise SsoError("The identity provider sent an oversized response.")
    data = resp.json()
    if not isinstance(data, dict):
        raise SsoError("Unexpected response from the identity provider.")
    return data


def discovery(provider: IdentityProvider) -> dict[str, Any]:
    key = f"oidc-discovery:{provider.pk}:{provider.issuer}"
    doc = cache.get(key)
    if doc is None:
        doc = _get_json(provider.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if doc.get("issuer", "").rstrip("/") != provider.issuer.rstrip("/"):
            raise SsoError("Discovery document issuer does not match the configured issuer.")
        cache.set(key, doc, 3600)
    return doc


def redirect_uri(provider: IdentityProvider) -> str:
    return settings.SITE_URL.rstrip("/") + reverse("sso:oidc_callback", args=[provider.slug])


def authorization_url(request: Any, provider: IdentityProvider, next_url: str) -> str:
    doc = discovery(provider)
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    request.session[SESSION_KEY] = {
        "slug": provider.slug,
        "state": state,
        "nonce": nonce,
        "verifier": verifier,
        "next": next_url,
    }
    params = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri(provider),
        "scope": provider.scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": create_s256_code_challenge(verifier),
        "code_challenge_method": "S256",
    }
    return f"{doc['authorization_endpoint']}?{urlencode(params)}"


def finish(request: Any, provider: IdentityProvider) -> tuple[Identity, str]:
    """Validate the callback and return the verified identity and the post-login URL."""
    pending = request.session.pop(SESSION_KEY, None)
    if not pending or pending.get("slug") != provider.slug:
        raise SsoError("Sign-in session expired. Please try again.")
    if request.GET.get("error"):
        raise SsoError("The identity provider refused the sign-in.")
    if not secrets.compare_digest(request.GET.get("state", ""), pending["state"]):
        raise SsoError("Sign-in state did not match. Please try again.")
    code = request.GET.get("code", "")
    if not code:
        raise SsoError("No authorization code received.")
    from threatledger.core.secrets import OIDC_SECRET_RE, env_secret

    client_secret = (
        env_secret(provider.client_secret_env)
        if OIDC_SECRET_RE.match(provider.client_secret_env or "")
        else None
    )
    if not client_secret:
        raise SsoError("Single sign-on is not fully configured (client secret missing).")
    doc = discovery(provider)
    try:
        resp = requests.post(
            doc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri(provider),
                "code_verifier": pending["verifier"],
            },
            auth=(provider.client_id, client_secret),
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        resp.raise_for_status()
        tokens = resp.json()
    except (requests.RequestException, ValueError) as exc:
        raise SsoError("The identity provider rejected the authorization code.") from exc
    id_token = tokens.get("id_token") if isinstance(tokens, dict) else None
    if not id_token:
        raise SsoError("No ID token received.")
    claims = verify_id_token(provider, doc, str(id_token), pending["nonce"])
    if claims.get("email_verified") is False:
        raise SsoError("Your email address is not verified at the identity provider.")
    groups = claims.get(provider.groups_attribute) if provider.groups_attribute else None
    ident = Identity(
        subject=str(claims["sub"]),
        email=str(claims.get(provider.email_attribute) or ""),
        name=str(claims.get(provider.name_attribute) or "") if provider.name_attribute else "",
        groups=[str(g) for g in groups] if isinstance(groups, list) else [],
    )
    return ident, pending.get("next") or "/"


def verify_id_token(
    provider: IdentityProvider, doc: dict[str, Any], id_token: str, nonce: str
) -> dict[str, Any]:
    keys = KeySet.import_key_set(_get_json(doc["jwks_uri"]))  # type: ignore[arg-type]
    try:
        token = jwt.decode(id_token, keys, algorithms=["RS256", "ES256", "PS256", "EdDSA"])
        registry = jwt.JWTClaimsRegistry(
            leeway=60,
            iss={"essential": True, "value": doc["issuer"]},
            aud={"essential": True, "value": provider.client_id},
            sub={"essential": True},
            exp={"essential": True},
            nonce={"essential": True, "value": nonce},
        )
        registry.validate(token.claims)
    except (JoseError, ValueError) as exc:
        raise SsoError("The ID token could not be verified.") from exc
    return dict(token.claims)
