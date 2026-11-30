from __future__ import annotations

from typing import Any, cast

from django.contrib import messages
from django.contrib.auth import views as auth_views
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse, reverse_lazy
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View
from django_otp import login as otp_login
from django_otp import match_token

from threatledger.audit.models import Action
from threatledger.audit.services import record

from . import mfa
from .permissions import AUTHENTICATED, PUBLIC, AccessControlMixin, access


class LoginView(AccessControlMixin, auth_views.LoginView):
    tl_access = PUBLIC
    template_name = "registration/login.html"
    redirect_authenticated_user = True

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        from .sso import enabled_providers

        ctx = super().get_context_data(**kwargs)
        ctx["sso_providers"] = enabled_providers()
        return ctx


class LogoutView(AccessControlMixin, auth_views.LogoutView):
    tl_access = PUBLIC  # POST-only (Django 5); harmless when anonymous


class PasswordChangeView(AccessControlMixin, auth_views.PasswordChangeView):
    tl_access = AUTHENTICATED
    template_name = "registration/password_change.html"
    success_url = reverse_lazy("accounts:password_change_done")


class PasswordChangeDoneView(AccessControlMixin, auth_views.PasswordChangeDoneView):
    tl_access = AUTHENTICATED
    template_name = "registration/password_change_done.html"


def _safe_next(request: HttpRequest, default: str = "/") -> str:
    target = request.POST.get("next") or request.GET.get("next") or default
    if url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return target
    return default


class MfaSetupView(AccessControlMixin, View):
    """Enrol an authenticator app (TOTP) and receive one-time recovery codes."""

    tl_access = AUTHENTICATED
    template_name = "registration/mfa_setup.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        user: Any = request.user
        enabled = mfa.has_mfa(user)
        ctx: dict[str, Any] = {
            "enabled": enabled,
            "required": mfa.mfa_required(user),
            "remaining": mfa.remaining_recovery_codes(user) if enabled else 0,
        }
        if not enabled:
            device = mfa.pending_device(user) or mfa.start_enrolment(user)
            ctx.update(qr_svg=mfa.qr_svg(device), manual_key=mfa.manual_key(device))
        return render(request, self.template_name, ctx)

    def post(self, request: HttpRequest) -> HttpResponse:
        user: Any = request.user
        action = request.POST.get("action")
        if action == "disable":
            if mfa.mfa_required(user):
                messages.error(request, "Your role requires two-factor authentication.")
            elif (
                not user.is_verified()
                or match_token(user, request.POST.get("otp_token", "")) is None
            ):
                messages.error(
                    request, "Enter a current code to turn two-factor authentication off."
                )
            else:
                mfa.disable(user)
                request.session[mfa.SESSION_FLAG] = False
                messages.success(request, "Two-factor authentication is off.")
            return redirect("accounts:mfa_setup")
        device = mfa.pending_device(user)
        codes = (
            mfa.confirm_enrolment(user, device, request.POST.get("otp_token", ""))
            if device
            else None
        )
        if codes is None:
            messages.error(
                request, "That code didn't match. Check your device clock and try again."
            )
            return redirect("accounts:mfa_setup")
        otp_login(request, user.totpdevice_set.get(confirmed=True))
        request.session[mfa.SESSION_FLAG] = True
        return render(request, "registration/mfa_codes.html", {"codes": codes})


class MfaVerifyView(AccessControlMixin, View):
    """Second step of sign-in for users with an authenticator."""

    tl_access = AUTHENTICATED
    template_name = "registration/mfa_verify.html"

    def _ctx(self, request: HttpRequest) -> dict[str, Any]:
        from .models import SecurityKey

        user: Any = request.user
        return {
            "next": _safe_next(request),
            "has_keys": SecurityKey.objects.filter(user=user).exists(),
            "has_totp": mfa.has_totp(user),
        }

    def get(self, request: HttpRequest) -> HttpResponse:
        user: Any = request.user
        if user.is_verified() or request.session.get(mfa.KEY_VERIFIED_FLAG):
            return redirect(_safe_next(request))
        return render(request, self.template_name, self._ctx(request))

    def post(self, request: HttpRequest) -> HttpResponse:
        user: Any = request.user
        token = request.POST.get("otp_token", "").strip().replace(" ", "")
        device = match_token(user, token) if token else None
        if device is None:
            record(
                Action.LOGIN_FAILED,
                user,
                actor=user,
                changes={"factor": [None, "otp"]},
            )
            messages.error(request, "Invalid or expired code.")
            return render(request, self.template_name, self._ctx(request), status=400)
        otp_login(request, device)
        record(
            Action.LOGIN,
            user,
            actor=user,
            changes={"factor": [None, device.__class__.__name__]},
        )
        return redirect(_safe_next(request))


class ApiTokenView(AccessControlMixin, View):
    """Personal API tokens: create (secret shown once), list, revoke."""

    tl_access = AUTHENTICATED
    template_name = "registration/api_tokens.html"
    DURATIONS = {"30": 30, "90": 90, "365": 365}

    def _render(self, request: HttpRequest, new_token: str | None = None) -> HttpResponse:
        user: Any = request.user
        from threatledger.api.models import ApiToken

        tokens = ApiToken.objects.filter(user=user)
        return render(request, self.template_name, {"tokens": tokens, "new_token": new_token})

    def get(self, request: HttpRequest) -> HttpResponse:
        return self._render(request)

    def post(self, request: HttpRequest) -> HttpResponse:
        user: Any = request.user
        from django.utils import timezone

        from threatledger.api.models import ApiToken

        if request.POST.get("revoke"):
            token = ApiToken.objects.filter(
                user=user, pk=request.POST["revoke"], revoked_at=None
            ).first()
            if token:
                token.revoked_at = timezone.now()
                token.save(update_fields=["revoked_at"])
                record(Action.UPDATE, token, actor=user, changes={"revoked": [False, True]})
                messages.success(request, f"Revoked “{token.name}”.")
            return redirect("accounts:tokens")
        name = request.POST.get("name", "").strip()
        days = self.DURATIONS.get(request.POST.get("days", ""), 90)
        if not name:
            messages.error(request, "Give the token a name (e.g. “CI pipeline”).")
            return redirect("accounts:tokens")
        if (
            ApiToken.objects.filter(
                user=user, revoked_at=None, expires_at__gt=timezone.now()
            ).count()
            >= 10
        ):
            messages.error(request, "You already have 10 active tokens. Revoke one first.")
            return redirect("accounts:tokens")
        token, raw = ApiToken.issue(user, name, days)
        record(
            Action.CREATE,
            token,
            actor=user,
            changes={
                "name": [None, token.name],
                "expires_at": [None, token.expires_at.isoformat()],
            },
        )
        return self._render(request, new_token=raw)


# ----------------------------------------------------------------------------- security keys
def _json_body(request: HttpRequest) -> dict[str, Any]:
    import json

    try:
        data = json.loads(request.body or b"{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


class SecurityKeysView(AccessControlMixin, View):
    tl_access = AUTHENTICATED
    template_name = "registration/security_keys.html"

    def get(self, request: HttpRequest) -> HttpResponse:
        from .models import SecurityKey, User

        return render(
            request,
            self.template_name,
            {"keys": SecurityKey.objects.filter(user=cast(User, request.user))},
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        from . import keys
        from .models import SecurityKey

        key = get_object_or_404(SecurityKey, pk=request.POST.get("remove", 0), user=request.user)
        keys.remove(request.user, key)
        request.session[mfa.SESSION_FLAG] = mfa.has_mfa(request.user)
        messages.success(request, f"Removed “{key.name}”.")
        return redirect("accounts:security_keys")


@access(AUTHENTICATED)
def key_register_options(request: HttpRequest) -> HttpResponse:
    from . import keys

    return HttpResponse(keys.registration_options(request), content_type="application/json")


@access(AUTHENTICATED)
def key_register(request: HttpRequest) -> JsonResponse:
    from . import keys

    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    data = _json_body(request)
    import json

    try:
        key = keys.register(
            request, json.dumps(data.get("credential") or {}), str(data.get("name", ""))
        )
    except keys.SecurityKeyError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    request.session[mfa.SESSION_FLAG] = True
    request.session[mfa.KEY_VERIFIED_FLAG] = True  # just proved possession of the key
    messages.success(request, f"Security key “{key.name}” added.")
    return JsonResponse({"next": reverse("accounts:security_keys")})


@access(AUTHENTICATED)
def key_auth_options(request: HttpRequest) -> HttpResponse:
    from . import keys

    try:
        body = keys.authentication_options(request)
    except keys.SecurityKeyError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return HttpResponse(body, content_type="application/json")


@access(AUTHENTICATED)
def key_auth(request: HttpRequest) -> JsonResponse:
    import json

    from . import keys

    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=405)
    data = _json_body(request)
    try:
        keys.authenticate(request, json.dumps(data.get("credential") or {}))
    except keys.SecurityKeyError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"next": _safe_next(request, str(data.get("next") or "/"))})
