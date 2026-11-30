"""SAML 2.0 Web SSO (SP-initiated, HTTP-Redirect request, HTTP-POST response) with pysaml2.

- Assertions must be signed by the IdP (checked by xmlsec1 against the IdP metadata).
- Unsolicited (IdP-initiated) responses are refused: every response must answer a request we
  made. Outstanding request IDs live in the cache (one-time, 10 minutes) because the POST back
  from the IdP is cross-site and the Lax session cookie is not sent with it.
"""

from __future__ import annotations

import shutil
from collections.abc import Iterator, MutableMapping

from django.conf import settings
from django.core.cache import cache
from django.urls import reverse
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.metadata import entity_descriptor
from saml2.response import StatusError
from saml2.saml import NAMEID_FORMAT_UNSPECIFIED

from .models import IdentityProvider
from .sso import Identity, SsoError

TTL = 600


def xmlsec_binary() -> str | None:
    return getattr(settings, "XMLSEC_BINARY", None) or shutil.which("xmlsec1")


def _urls(provider: IdentityProvider) -> tuple[str, str]:
    base = settings.SITE_URL.rstrip("/")
    return (
        base + reverse("sso:saml_metadata", args=[provider.slug]),
        base + reverse("sso:saml_acs", args=[provider.slug]),
    )


def config(provider: IdentityProvider) -> SPConfig:
    entity_id, acs = _urls(provider)
    binary = xmlsec_binary()
    if binary is None:
        raise SsoError("SAML is unavailable: xmlsec1 is not installed on the server.")
    conf = SPConfig()
    conf.load(
        {
            "entityid": entity_id,
            "xmlsec_binary": binary,
            "allow_unknown_attributes": True,
            "service": {
                "sp": {
                    "endpoints": {"assertion_consumer_service": [(acs, BINDING_HTTP_POST)]},
                    "allow_unsolicited": False,
                    "authn_requests_signed": False,
                    "want_assertions_signed": True,
                    "want_response_signed": False,
                    "name_id_format": NAMEID_FORMAT_UNSPECIFIED,
                }
            },
            "metadata": {"inline": [provider.idp_metadata_xml]}
            if provider.idp_metadata_xml
            else {},
        }
    )
    return conf


class _Outstanding(MutableMapping[str, str]):
    """pysaml2's outstanding-queries mapping, backed by the cache (one-time use)."""

    def __init__(self, provider: IdentityProvider) -> None:
        self.prefix = f"saml:{provider.slug}:"

    def __getitem__(self, key: str) -> str:
        value = cache.get(self.prefix + key)
        if value is None:
            raise KeyError(key)
        return str(value)

    def __setitem__(self, key: str, value: str) -> None:
        cache.set(self.prefix + key, value, TTL)

    def __delitem__(self, key: str) -> None:
        cache.delete(self.prefix + key)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and cache.get(self.prefix + key) is not None

    def __iter__(self) -> Iterator[str]:  # pragma: no cover - pysaml2 only uses lookups
        return iter(())

    def __len__(self) -> int:  # pragma: no cover
        return 0


def login_redirect(provider: IdentityProvider, next_url: str) -> str:
    client = Saml2Client(config=config(provider))
    req_id, info = client.prepare_for_authenticate(
        relay_state=next_url, binding=BINDING_HTTP_REDIRECT
    )
    _Outstanding(provider)[req_id] = next_url
    headers = dict(info["headers"])
    return str(headers["Location"])


def finish(provider: IdentityProvider, saml_response: str) -> tuple[Identity, str]:
    if not saml_response:
        raise SsoError("No SAML response received.")
    client = Saml2Client(config=config(provider))
    outstanding = _Outstanding(provider)
    try:
        resp = client.parse_authn_request_response(
            saml_response, BINDING_HTTP_POST, outstanding=outstanding
        )
    except StatusError as exc:
        raise SsoError("The identity provider refused the sign-in.") from exc
    except Exception as exc:  # pysaml2 raises many types for invalid/forged responses
        raise SsoError("The SAML response could not be verified.") from exc
    if resp is None:
        raise SsoError("The SAML response could not be verified.")
    next_url = outstanding.get(resp.in_response_to, "/")
    del outstanding[resp.in_response_to]  # one-time: replays are refused
    attrs = resp.get_identity() or {}

    def first(name: str) -> str:
        values = attrs.get(name) or []
        return str(values[0]) if values else ""

    name_id = resp.name_id.text if resp.name_id is not None else ""
    email = first(provider.email_attribute) or (name_id if "@" in name_id else "")
    groups = (
        [str(g) for g in attrs.get(provider.groups_attribute, [])]
        if provider.groups_attribute
        else []
    )
    ident = Identity(
        subject=name_id or email,
        email=email,
        name=first(provider.name_attribute) if provider.name_attribute else "",
        groups=groups,
    )
    return ident, next_url


def metadata_xml(provider: IdentityProvider) -> str:
    return str(entity_descriptor(config(provider)))
