from __future__ import annotations

from typing import Any

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from threatledger.accounts.permissions import access, can
from threatledger.accounts.roles import Cap

from . import services
from .forms import ProcessForm
from .models import HORIZONS, IMPACT_CATEGORIES, IMPACT_LEVELS

LINKS = ("assets", "vendors", "depends_on", "recovery_controls")
LEVEL_CSS = {
    0: "bg-slate-50 text-slate-400",
    1: "bg-green-100 text-green-800",
    2: "bg-lime-100 text-lime-800",
    3: "bg-amber-100 text-amber-800",
    4: "bg-orange-200 text-orange-900",
    5: "bg-red-200 text-red-900",
}


def _process(request: HttpRequest, ref: str) -> Any:
    return get_object_or_404(
        services.visible_processes(request.user).select_related("owner", "business_unit"),
        ref__iexact=ref,
    )


def _apply_errors(form: Any, exc: Exception) -> None:
    if isinstance(exc, ValidationError) and hasattr(exc, "message_dict"):
        for field, errs in exc.message_dict.items():
            form.add_error(field if field in form.fields else None, errs)
    else:
        form.add_error(None, " ".join(getattr(exc, "messages", [str(exc)])))


def _grid_rows(
    grid: dict[tuple[str, str], int],
) -> list[tuple[str, str, list[tuple[str, int, str]]]]:
    return [
        (
            cat,
            label,
            [(h, grid.get((cat, h), 0), LEVEL_CSS[grid.get((cat, h), 0)]) for h, _, _ in HORIZONS],
        )
        for cat, label in IMPACT_CATEGORIES
    ]


@access(Cap.VIEW_RESILIENCE)
def process_list(request: HttpRequest) -> HttpResponse:
    qs = services.visible_processes(request.user).select_related("owner")
    if request.GET.get("all") != "1":
        qs = qs.filter(status="active")
    results = services.analyse(list(qs))
    tier = request.GET.get("tier", "")
    if tier:
        results = [a for a in results if a.tier_key == tier]
    if request.GET.get("gaps") == "1":
        results = [a for a in results if a.gaps]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4}
    results.sort(key=lambda a: (order[a.tier_key], a.process.ref))
    return render(
        request,
        "resilience/process_list.html",
        {
            "results": results,
            "tier": tier,
            "gaps_only": request.GET.get("gaps") == "1",
            "can_manage": can(request.user, Cap.MANAGE_RESILIENCE),
        },
    )


@access(Cap.MANAGE_RESILIENCE)
def process_form(request: HttpRequest, ref: str | None = None) -> HttpResponse:
    p = _process(request, ref) if ref else None
    form = ProcessForm(request.POST or None, instance=p, user=request.user)
    if request.method == "POST" and form.is_valid():
        data = dict(form.cleaned_data)
        links = {name: data.pop(name) for name in LINKS}
        try:
            if p:
                p = services.update_process(p, user=request.user, data=data, links=links)
            else:
                p = services.create_process(user=request.user, data=data, links=links)
        except (ValidationError, services.ResilienceError) as exc:
            _apply_errors(form, exc)
        else:
            messages.success(request, f"{p.ref} saved.")
            return redirect("resilience:detail", p.ref)
    return render(request, "resilience/process_form.html", {"form": form, "p": p})


@access(Cap.VIEW_RESILIENCE)
def process_detail(request: HttpRequest, ref: str) -> HttpResponse:
    p = _process(request, ref)
    (a,) = services.analyse([p])
    return render(
        request,
        "resilience/process_detail.html",
        {
            "p": p,
            "a": a,
            "rows": _grid_rows(a.grid),
            "horizons": HORIZONS,
            "levels": IMPACT_LEVELS,
            "dependants": p.dependants.all(),
            "can_manage": can(request.user, Cap.MANAGE_RESILIENCE),
        },
    )


@access(Cap.MANAGE_RESILIENCE)
def process_impacts(request: HttpRequest, ref: str) -> HttpResponse:
    p = _process(request, ref)
    if request.method == "POST":
        grid: dict[tuple[str, str], int] = {}
        for cat, _ in IMPACT_CATEGORIES:
            for h, _, _ in HORIZONS:
                raw = request.POST.get(f"{cat}__{h}", "0")
                grid[(cat, h)] = int(raw) if raw.isdigit() else -1
        try:
            services.set_impacts(p, user=request.user, grid=grid)
        except services.ResilienceError as exc:
            messages.error(request, str(exc))
        else:
            messages.success(request, "Impact assessment saved.")
            return redirect("resilience:detail", p.ref)
    (a,) = services.analyse([p])
    return render(
        request,
        "resilience/impact_form.html",
        {
            "p": p,
            "rows": _grid_rows(a.grid),
            "horizons": HORIZONS,
            "levels": IMPACT_LEVELS,
        },
    )
