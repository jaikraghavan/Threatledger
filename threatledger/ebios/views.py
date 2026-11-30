from __future__ import annotations

from typing import Any

from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from threatledger.accounts.permissions import access, can
from threatledger.accounts.roles import Cap
from threatledger.audit.models import Action
from threatledger.audit.services import record

from . import export, services
from .forms import FORMS, StudyForm, TreatmentForm


def _post_only(request: HttpRequest) -> None:
    if request.method != "POST":
        raise PermissionDenied("POST required")


def _study(request: HttpRequest, ref: str) -> Any:
    return get_object_or_404(services.visible_studies(request.user), ref__iexact=ref)


def _msg(exc: Exception) -> str:
    if isinstance(exc, ValidationError) and hasattr(exc, "message_dict"):
        return " ".join(f"{k}: {' '.join(v)}" for k, v in exc.message_dict.items())
    return " ".join(getattr(exc, "messages", [str(exc)]))


@access(Cap.VIEW_RISKS)
def study_list(request: HttpRequest) -> HttpResponse:
    studies = list(services.visible_studies(request.user).select_related("owner"))
    return render(
        request,
        "ebios/study_list.html",
        {
            "rows": [(s, services.progress(s)) for s in studies],
            "can_edit": services.can_edit(request.user),
        },
    )


@access(Cap.EDIT_RISKS)
def study_form(request: HttpRequest, ref: str | None = None) -> HttpResponse:
    study = _study(request, ref) if ref else None
    form = StudyForm(request.POST or None, instance=study, user=request.user)
    if request.method == "POST" and form.is_valid():
        data = dict(form.cleaned_data)
        baseline = data.pop("baseline_frameworks")
        try:
            if study:
                study = services.update_study(
                    study, user=request.user, data=data, baseline=baseline
                )
            else:
                study = services.create_study(user=request.user, data=data, baseline=baseline)
        except (ValidationError, services.EbiosError) as exc:
            form.add_error(None, _msg(exc))
        else:
            return redirect("ebios:detail", study.ref)
    return render(request, "ebios/study_form.html", {"form": form, "study": study})


@access(Cap.VIEW_RISKS)
def study_detail(request: HttpRequest, ref: str) -> HttpResponse:
    study = _study(request, ref)
    editable = services.can_edit(request.user, study)
    return render(
        request,
        "ebios/study_detail.html",
        {
            "study": study,
            "progress": services.progress(study),
            "values": study.values.select_related("process").prefetch_related("assets"),
            "feared": study.feared_events.select_related("value"),
            "origins": study.origins.select_related("group"),
            "stakeholders": study.stakeholders.select_related("entity"),
            "strategic": [
                (s, services.scenario_gravity(s))
                for s in study.strategic.select_related("origin").prefetch_related(
                    "feared_events", "stakeholders"
                )
            ],
            "operational": services.operational_views(study),
            "forms": {k: f(study=study, user=request.user, prefix=k) for k, f in FORMS.items()}
            if editable
            else {},
            "editable": editable,
            "can_close": can(request.user, Cap.EDIT_RISKS),
        },
    )


@access(Cap.EDIT_RISKS)
def item_add(request: HttpRequest, ref: str, kind: str) -> HttpResponse:
    _post_only(request)
    study = _study(request, ref)
    form_class = FORMS.get(kind)
    if form_class is None:
        raise Http404
    form = form_class(request.POST, study=study, user=request.user, prefix=kind)
    if form.is_valid():
        data, m2m = form.split()
        try:
            services.add_item(study, kind, user=request.user, data=data, m2m=m2m)
        except (ValidationError, services.EbiosError) as exc:
            messages.error(request, _msg(exc))
        else:
            messages.success(request, "Added.")
    else:
        messages.error(request, _msg(ValidationError(form.errors)))
    return redirect(f"/ebios/{study.ref}/#{kind}")


@access(Cap.EDIT_RISKS)
def item_remove(request: HttpRequest, ref: str, kind: str, pk: int) -> HttpResponse:
    _post_only(request)
    study = _study(request, ref)
    try:
        services.remove_item(study, kind, pk, user=request.user)
    except services.EbiosError as exc:
        messages.error(request, str(exc))
    return redirect(f"/ebios/{study.ref}/#{kind}")


@access(Cap.VIEW_RISKS)
def operational_edit(request: HttpRequest, ref: str, pk: int) -> HttpResponse:
    study = _study(request, ref)
    op = get_object_or_404(study.operational, pk=pk)
    if request.method == "POST":
        if not services.can_edit(request.user, study):
            raise PermissionDenied("You cannot change this study.")
        if request.POST.get("action") == "register":
            try:
                risk = services.create_register_risk(op, user=request.user)
            except services.EbiosError as exc:
                messages.error(request, str(exc))
            else:
                messages.success(request, f"Created {risk.ref} in the risk register.")
            return redirect("ebios:operational", study.ref, op.pk)
        form = TreatmentForm(request.POST, instance=op, user=request.user)
        if form.is_valid():
            data = dict(form.cleaned_data)
            measures = data.pop("measures")
            try:
                services.update_operational(op, user=request.user, data=data, measures=measures)
            except (ValidationError, services.EbiosError) as exc:
                form.add_error(None, _msg(exc))
            else:
                messages.success(request, "Treatment saved.")
                return redirect(f"/ebios/{study.ref}/#operational")
    else:
        form = TreatmentForm(instance=op, user=request.user)
    view = next(v for v in services.operational_views(study) if v.scenario.pk == op.pk)
    return render(
        request,
        "ebios/operational.html",
        {
            "study": study,
            "v": view,
            "form": form,
            "editable": services.can_edit(request.user, study),
        },
    )


@access(Cap.EDIT_RISKS)
def study_complete(request: HttpRequest, ref: str) -> HttpResponse:
    _post_only(request)
    study = _study(request, ref)
    try:
        services.set_completed(
            study, user=request.user, completed=request.POST.get("reopen") != "1"
        )
    except services.EbiosError as exc:
        messages.error(request, str(exc))
    return redirect("ebios:detail", study.ref)


@access(Cap.EXPORT_DATA)
def study_export(request: HttpRequest, ref: str) -> HttpResponse:
    study = _study(request, ref)
    body = export.workbook(study)
    record(Action.EXPORT, study, actor=request.user, changes={"format": [None, "xlsx"]})
    response = HttpResponse(
        body, content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    response["Content-Disposition"] = f'attachment; filename="ebios-{study.ref}.xlsx"'
    response["X-Content-Type-Options"] = "nosniff"
    return response
