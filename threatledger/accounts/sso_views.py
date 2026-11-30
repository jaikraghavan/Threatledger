"""Public SSO endpoints: start sign-in, OIDC callback, SAML ACS and SAML SP metadata."""

from __future__ import annotations

from django.contrib import messages
from django.core.cache import cache
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.csrf import csrf_exempt

from threatledger.audit.models import Action
from threatledger.audit.services import record
from threatledger.core.context import client_ip

from . import oidc, saml
from .models import IdentityProvider
from .permissions import PUBLIC, access
from .sso import SsoError, complete_login

LIMIT, WINDOW = 60, 600


def _limited(request: HttpRequest) -> bool:
    key = f"sso:{client_ip(request) or 'unknown'}"
    try:
        n = cache.incr(key)
    except ValueError:
        cache.set(key, 1, WINDOW)
        n = 1
    return n > LIMIT


def _provider(slug: str, *, enabled: bool = True) -> IdentityProvider:
    qs = IdentityProvider.objects.select_related("organisation")
    if enabled:
        qs = qs.filter(enabled=True)
    return get_object_or_404(qs, slug=slug)


def _safe(request: HttpRequest, url: str) -> str:
    if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}):
        return url if url.startswith("/") and not url.startswith("//") else "/"
    return "/"


def _fail(request: HttpRequest, provider: IdentityProvider, exc: SsoError) -> HttpResponse:
    record(
        Action.LOGIN_FAILED,
        object_type="accounts.identityprovider",
        object_repr=provider.slug,
        changes={"sso": [None, provider.slug], "reason": [None, str(exc)]},
    )
    messages.error(request, str(exc))
    return redirect("accounts:login")


@access(PUBLIC)
def start(request: HttpRequest, slug: str) -> HttpResponse:
    if _limited(request):
        return HttpResponse("Too many attempts. Try again later.", status=429)
    provider = _provider(slug)
    nxt = _safe(request, request.GET.get("next", "/"))
    try:
        if provider.kind == IdentityProvider.Kind.OIDC:
            url = oidc.authorization_url(request, provider, nxt)
        else:
            url = saml.login_redirect(provider, nxt)
    except SsoError as exc:
        return _fail(request, provider, exc)
    return redirect(url)


@access(PUBLIC)
def oidc_callback(request: HttpRequest, slug: str) -> HttpResponse:
    if _limited(request):
        return HttpResponse("Too many attempts. Try again later.", status=429)
    provider = _provider(slug)
    if provider.kind != IdentityProvider.Kind.OIDC:
        raise Http404
    try:
        ident, nxt = oidc.finish(request, provider)
        complete_login(request, provider, ident)
    except SsoError as exc:
        return _fail(request, provider, exc)
    return redirect(_safe(request, nxt))


@csrf_exempt  # the IdP posts here cross-site; the signed, solicited assertion is the protection
@access(PUBLIC)
def saml_acs(request: HttpRequest, slug: str) -> HttpResponse:
    if request.method != "POST":
        return HttpResponse(status=405)
    if _limited(request):
        return HttpResponse("Too many attempts. Try again later.", status=429)
    provider = _provider(slug)
    if provider.kind != IdentityProvider.Kind.SAML:
        raise Http404
    try:
        ident, nxt = saml.finish(provider, request.POST.get("SAMLResponse", ""))
        complete_login(request, provider, ident)
    except SsoError as exc:
        return _fail(request, provider, exc)
    return redirect(_safe(request, nxt))


@access(PUBLIC)
def saml_metadata(request: HttpRequest, slug: str) -> HttpResponse:
    provider = _provider(slug, enabled=False)
    if provider.kind != IdentityProvider.Kind.SAML:
        raise Http404
    try:
        xml = saml.metadata_xml(provider)
    except SsoError as exc:
        return HttpResponse(str(exc), status=503, content_type="text/plain")
    return HttpResponse(xml, content_type="application/samlmetadata+xml")
