from __future__ import annotations

from typing import Any

from django import forms

from threatledger.accounts.permissions import current_organisation
from threatledger.core.forms import style_form

from .models import BusinessUnit, CustomField


class BusinessUnitForm(forms.ModelForm):
    class Meta:
        model = BusinessUnit
        fields = ["name", "code", "parent"]
        help_texts = {"parent": "Leave empty for a top-level unit."}

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        qs = BusinessUnit.objects.filter(organisation=current_organisation(user))
        if self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)
        self.fields["parent"].queryset = qs  # type: ignore[attr-defined]
        self.fields["parent"].required = False
        style_form(self)


class CustomFieldForm(forms.ModelForm):
    choices_text = forms.CharField(
        label="Choices (one per line)",
        required=False,
        widget=forms.Textarea(attrs={"rows": 4}),
        help_text="Only used by the Choice type.",
    )

    class Meta:
        model = CustomField
        fields = ["target", "key", "label", "kind", "required", "help_text", "order", "active"]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            # Fixed after creation: stored values are keyed by target + key.
            for name in ("target", "key"):
                self.fields[name].disabled = True
            self.initial["choices_text"] = "\n".join(self.instance.choices or [])
        style_form(self)

    def service_data(self) -> dict[str, Any]:
        data = dict(self.cleaned_data)
        data["choices"] = data.pop("choices_text", "")
        return data
