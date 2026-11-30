"""SAML 2.0 sign-in against an in-process pysaml2 IdP with a freshly generated signing key.

Signature checks need the ``xmlsec1`` binary, so these tests are skipped where it is missing
(it is installed in CI and in the Docker image).
"""

from __future__ import annotations

import base64
import datetime as dt
import shutil
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from threatledger.accounts.models import IdentityProvider
from threatledger.accounts.roles import Role

pytestmark = pytest.mark.skipif(shutil.which("xmlsec1") is None, reason="xmlsec1 not installed")

IDP_ENTITY = "https://idp.example.test/saml"
SITE = "http://testserver"


def _keypair(tmp: Path) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_path, cert_path = tmp / "idp.key", tmp / "idp.crt"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(key_path), str(cert_path)


class FakeIdP:
    def __init__(self, tmp: Path, sp_metadata: str) -> None:
        from saml2 import BINDING_HTTP_REDIRECT
        from saml2.config import IdPConfig
        from saml2.metadata import entity_descriptor
        from saml2.saml import NAME_FORMAT_BASIC
        from saml2.server import Server

        key, cert = _keypair(tmp)
        conf = IdPConfig()
        conf.load(
            {
                "entityid": IDP_ENTITY,
                "xmlsec_binary": shutil.which("xmlsec1"),
                "key_file": key,
                "cert_file": cert,
                "allow_unknown_attributes": True,
                "service": {
                    "idp": {
                        "endpoints": {
                            "single_sign_on_service": [
                                ("https://idp.example.test/sso", BINDING_HTTP_REDIRECT)
                            ]
                        },
                        "policy": {
                            "default": {
                                "lifetime": {"minutes": 5},
                                "attribute_restrictions": None,
                                "name_form": NAME_FORMAT_BASIC,
                            }
                        },
                    }
                },
                "metadata": {"inline": [sp_metadata]},
            }
        )
        self.server = Server(config=conf)
        self.metadata = str(entity_descriptor(conf))

    def respond(self, redirect_url: str, email: str, *, sign: bool = True) -> tuple[str, str]:
        """Answer the AuthnRequest in ``redirect_url``; returns (SAMLResponse, ACS URL)."""
        from saml2 import BINDING_HTTP_REDIRECT
        from saml2.saml import NAMEID_FORMAT_EMAILADDRESS, NameID

        q = parse_qs(urlparse(redirect_url).query)
        req = self.server.parse_authn_request(q["SAMLRequest"][0], BINDING_HTTP_REDIRECT)
        msg = req.message
        resp = self.server.create_authn_response(
            identity={"email": [email], "name": ["Sam Ple"], "groups": ["grc-auditors"]},
            in_response_to=msg.id,
            destination=msg.assertion_consumer_service_url,
            sp_entity_id=msg.issuer.text,
            name_id=NameID(format=NAMEID_FORMAT_EMAILADDRESS, text=email),
            sign_assertion=sign,
            sign_response=sign,
            userid=email,
        )
        return base64.b64encode(str(resp).encode()).decode(), msg.assertion_consumer_service_url


@pytest.fixture(autouse=True)
def _site(settings):
    settings.SITE_URL = SITE
    cache.clear()


@pytest.fixture
def setup(org, tmp_path, client_for):
    provider = IdentityProvider.objects.create(
        organisation=org,
        slug="adfs",
        name="ADFS",
        kind=IdentityProvider.Kind.SAML,
        enabled=False,
        role_mapping={"grc-auditors": "auditor"},
    )
    sp_metadata = client_for(Role.VIEWER).get(reverse("sso:saml_metadata", args=["adfs"]))
    assert sp_metadata.status_code == 200
    idp = FakeIdP(tmp_path, sp_metadata.content.decode())
    provider.idp_metadata_xml = idp.metadata
    provider.enabled = True
    provider.save()
    return provider, idp


def _begin(c: Client, next_url: str = "/controls/") -> str:
    resp = c.get(reverse("sso:start", args=["adfs"]), {"next": next_url})
    assert resp.status_code == 302 and resp["Location"].startswith("https://idp.example.test/sso")
    return resp["Location"]


def test_sp_metadata(setup):
    body = Client().get(reverse("sso:saml_metadata", args=["adfs"])).content.decode()
    assert "AssertionConsumerService" in body and "/sso/adfs/acs/" in body


def test_saml_login_end_to_end(setup, make_user):
    user = make_user(Role.VIEWER, username="sam")
    saml_response, acs = setup[1].respond(_begin(Client()), "sam@example.com")
    assert urlparse(acs).path == reverse("sso:saml_acs", args=["adfs"])
    c = Client()  # the IdP's cross-site POST arrives without the session cookie
    resp = c.post(acs, {"SAMLResponse": saml_response})
    assert resp.status_code == 302 and resp["Location"] == "/controls/"
    assert int(c.session["_auth_user_id"]) == user.pk


def test_saml_replay_is_refused(setup, make_user):
    make_user(Role.VIEWER, username="sam")
    c = Client()
    saml_response, acs = setup[1].respond(_begin(c), "sam@example.com")
    first = Client()
    first.post(acs, {"SAMLResponse": saml_response})
    assert "_auth_user_id" in first.session
    second = Client()
    second.post(acs, {"SAMLResponse": saml_response})
    assert "_auth_user_id" not in second.session


def test_unsigned_response_is_refused(setup, make_user):
    make_user(Role.VIEWER, username="sam")
    saml_response, acs = setup[1].respond(_begin(Client()), "sam@example.com", sign=False)
    c = Client()
    c.post(acs, {"SAMLResponse": saml_response})
    assert "_auth_user_id" not in c.session


def test_tampered_response_is_refused(setup, make_user):
    make_user(Role.VIEWER, username="sam")
    make_user(Role.ADMIN, username="boss")
    saml_response, acs = setup[1].respond(_begin(Client()), "sam@example.com")
    xml = base64.b64decode(saml_response).decode().replace("sam@example.com", "boss@example.com")
    c = Client()
    c.post(acs, {"SAMLResponse": base64.b64encode(xml.encode()).decode()})
    assert "_auth_user_id" not in c.session


def test_unsolicited_response_is_refused(setup, make_user):
    make_user(Role.VIEWER, username="sam")
    saml_response, acs = setup[1].respond(_begin(Client()), "sam@example.com")
    cache.clear()  # the request we sent is forgotten: the response is now unsolicited
    c = Client()
    c.post(acs, {"SAMLResponse": saml_response})
    assert "_auth_user_id" not in c.session
