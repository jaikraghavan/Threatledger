"""Organisation-defined custom fields (Phase 15).

Definitions are ``org.CustomField`` rows; values live in each target model's ``custom``
JSON column. ``CustomFieldsMixin`` adds the form fields and folds the cleaned values into
``cleaned_data["custom"]`` so the existing services save and audit them like any other
field. Values for inactive or deleted definitions are preserved untouched.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from django import forms
from django.db.models import Model

from threatledger.core.forms import style_form

from .models import CustomField

PREFIX = "cf_"

_MODELS = {
    "risks.risk": CustomField.Target.RISK,
    "risks.asset": CustomField.Target.ASSET,
    "controls.control": CustomField.Target.CONTROL,
    "vendors.entity": CustomField.Target.ENTITY,
    "findings.finding": CustomField.Target.FINDING,
}


def target_for(obj: Model | type[Model]) -> str | None:
    return _MODELS.get(obj._meta.label_lower)


def definitions(org_id: int | None, target: str, *, active: bool = True) -> list[CustomField]:
    if org_id is None:
        return []
    qs = CustomField.objects.filter(organisation_id=org_id, target=target)
    if active:
        qs = qs.filter(active=True)
    return list(qs)


def form_field(d: CustomField) -> forms.Field:
    common: dict[str, Any] = {"label": d.label, "required": d.required, "help_text": d.help_text}
    match d.kind:
        case CustomField.Kind.LONGTEXT:
            return forms.CharField(
                max_length=5000, widget=forms.Textarea(attrs={"rows": 3}), **common
            )
        case CustomField.Kind.NUMBER:
            return forms.DecimalField(max_digits=18, decimal_places=4, **common)
        case CustomField.Kind.DATE:
            return forms.DateField(widget=forms.DateInput(attrs={"type": "date"}), **common)
        case CustomField.Kind.BOOLEAN:
            return forms.BooleanField(**{**common, "required": False})
        case CustomField.Kind.CHOICE:
            opts = [("", "—")] + [(c, c) for c in d.choices or []]
            return forms.ChoiceField(choices=opts, **common)
        case CustomField.Kind.URL:
            return forms.URLField(max_length=500, assume_scheme="https", **common)
        case _:
            return forms.CharField(max_length=500, **common)


def to_json(d: CustomField, value: Any) -> Any:
    """Cleaned form value → JSON-safe stored value (None means 'unset')."""
    if value in (None, ""):
        return False if d.kind == CustomField.Kind.BOOLEAN else None
    if d.kind == CustomField.Kind.NUMBER:
        number = float(value)
        return int(number) if number.is_integer() else number
    if isinstance(value, date):
        return value.isoformat()
    return value


def from_json(d: CustomField, value: Any) -> Any:
    """Stored value → form initial."""
    if value is None:
        return None
    if d.kind == CustomField.Kind.DATE:
        try:
            return date.fromisoformat(str(value))
        except ValueError:
            return None
    return value


def display(d: CustomField, value: Any) -> str:
    if value is None or value == "":
        return ""
    if d.kind == CustomField.Kind.BOOLEAN:
        return "Yes" if value else "No"
    return str(value)


def safe_href(d: CustomField, text: str) -> str:
    """A link target only for http(s) URLs; a definition may have changed kind later."""
    if d.kind == CustomField.Kind.URL and text.lower().startswith(("https://", "http://")):
        return text
    return ""


def values_for(
    obj: Any, defs: list[CustomField] | None = None
) -> list[tuple[CustomField, str, str]]:
    """(definition, display text, safe href) for the active fields of ``obj``, in order."""
    target = target_for(obj)
    if target is None:
        return []
    if defs is None:
        defs = definitions(obj.organisation_id, target)
    stored = obj.custom or {}
    rows = []
    for d in defs:
        text = display(d, stored.get(d.key))
        rows.append((d, text, safe_href(d, text)))
    return rows


class CustomFieldsMixin(forms.BaseForm):
    """Adds ``cf_<key>`` fields for the org's active definitions of the form's model.

    Call ``self.add_custom_fields(user)`` at the end of ``__init__``. After validation,
    ``cleaned_data["custom"]`` holds the merged dict and the ``cf_`` keys are removed.
    """

    custom_defs: list[CustomField]

    def add_custom_fields(self, user: Any) -> None:
        from threatledger.accounts.permissions import current_organisation

        org_id = getattr(current_organisation(user), "pk", None)
        instance = getattr(self, "instance", None)
        target = target_for(self._meta.model)  # type: ignore[attr-defined]
        self.custom_defs = definitions(org_id, target) if target else []
        stored = (getattr(instance, "custom", None) or {}) if instance is not None else {}
        for d in self.custom_defs:
            self.fields[PREFIX + d.key] = form_field(d)
            if d.key in stored:
                self.initial[PREFIX + d.key] = from_json(d, stored[d.key])
        style_form(self)

    def clean(self) -> dict[str, Any]:
        cleaned = super().clean() or self.cleaned_data
        defs = getattr(self, "custom_defs", [])
        if defs:
            instance = getattr(self, "instance", None)
            merged = dict(getattr(instance, "custom", None) or {})
            for d in defs:
                name = PREFIX + d.key
                if name in cleaned:
                    merged[d.key] = to_json(d, cleaned.pop(name))
            cleaned["custom"] = merged
        return cleaned

    def _post_clean(self) -> None:
        super()._post_clean()  # type: ignore[misc]
        if "custom" in self.cleaned_data and hasattr(self, "instance"):
            self.instance.custom = self.cleaned_data["custom"]

    def custom_field_names(self) -> list[str]:
        return [PREFIX + d.key for d in getattr(self, "custom_defs", [])]

    def custom_bound_fields(self) -> list[forms.BoundField]:
        return [self[n] for n in self.custom_field_names()]
