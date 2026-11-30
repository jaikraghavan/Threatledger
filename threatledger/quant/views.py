from __future__ import annotations

from typing import Any

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from threatledger.accounts.permissions import access
from threatledger.accounts.roles import Cap

from . import services
from .forms import ScenarioForm, TreatmentForm
from .presets import FIELDS, PRESETS


def _scenario(request: HttpRequest, ref: str) -> Any:
    return get_object_or_404(
        services.visible_scenarios(request.user).select_related("risk"), ref__iexact=ref
    )


def _apply_errors(form: Any, exc: Exception) -> None:
    if isinstance(exc, ValidationError) and hasattr(exc, "message_dict"):
        for field, errs in exc.message_dict.items():
            form.add_error(field if field in form.fields else None, errs)
    else:
        form.add_error(None, " ".join(getattr(exc, "messages", [str(exc)])))


@access(Cap.VIEW_RISKS)
def scenario_list(request: HttpRequest) -> HttpResponse:
    scenarios = list(services.visible_scenarios(request.user).select_related("risk"))
    rows = [(s, services.analyse(s, with_treatments=False).baseline) for s in scenarios]
    totals: dict[str, float] = {}
    for s, r in rows:
        totals[s.currency] = totals.get(s.currency, 0.0) + r.ale
    return render(
        request,
        "quant/scenario_list.html",
        {
            "rows": rows,
            "totals": sorted(totals.items()),
            "can_edit": services.can_edit(request.user),
        },
    )


@access(Cap.EDIT_RISKS)
def scenario_form(request: HttpRequest, ref: str | None = None) -> HttpResponse:
    s = _scenario(request, ref) if ref else None
    data = request.POST.copy() if request.method == "POST" else None
    preset_key = str(data.get("preset", "")) if data is not None else ""
    if data is not None and s is None and preset_key in PRESETS and data.get("apply") == "1":
        preset = PRESETS[preset_key]
        for name in FIELDS:
            data[name] = str(preset[name])
        data["name"] = data.get("name") or str(preset["label"])
        form = ScenarioForm(None, initial=data.dict(), user=request.user)
        return render(request, "quant/scenario_form.html", {"form": form, "s": s})
    form = ScenarioForm(data, instance=s, user=request.user)
    if data is not None and form.is_valid():
        cleaned = dict(form.cleaned_data)
        cleaned.pop("preset", None)
        try:
            if s:
                s = services.update_scenario(s, user=request.user, data=cleaned)
            else:
                s = services.create_scenario(user=request.user, data=cleaned)
        except (ValidationError, services.QuantError) as exc:
            _apply_errors(form, exc)
        else:
            messages.success(request, f"{s.ref} saved.")
            return redirect("quant:detail", s.ref)
    return render(request, "quant/scenario_form.html", {"form": form, "s": s})


@access(Cap.VIEW_RISKS)
def scenario_detail(request: HttpRequest, ref: str) -> HttpResponse:
    s = _scenario(request, ref)
    a = services.analyse(s)
    return render(
        request,
        "quant/scenario_detail.html",
        {
            "s": s,
            "a": a,
            "treatments": list(zip(s.treatments.select_related("control"), a.options, strict=True)),
            "treatment_form": TreatmentForm(user=request.user, prefix="t")
            if services.can_edit(request.user)
            else None,
            "can_edit": services.can_edit(request.user),
        },
    )


@access(Cap.EDIT_RISKS)
def treatment_add(request: HttpRequest, ref: str) -> HttpResponse:
    if request.method != "POST":
        raise PermissionDenied("POST required")
    s = _scenario(request, ref)
    form = TreatmentForm(request.POST, user=request.user, prefix="t")
    if form.is_valid():
        try:
            services.add_treatment(s, user=request.user, data=dict(form.cleaned_data))
        except (ValidationError, services.QuantError) as exc:
            messages.error(request, " ".join(getattr(exc, "messages", [str(exc)])))
        else:
            messages.success(request, "Treatment option added.")
    else:
        messages.error(request, "Check the treatment values (reductions are 0–100 %).")
    return redirect("quant:detail", s.ref)


@access(Cap.EDIT_RISKS)
def treatment_remove(request: HttpRequest, ref: str, pk: int) -> HttpResponse:
    if request.method != "POST":
        raise PermissionDenied("POST required")
    s = _scenario(request, ref)
    services.remove_treatment(get_object_or_404(s.treatments, pk=pk), user=request.user)
    return redirect("quant:detail", s.ref)
