from __future__ import annotations

from typing import Any

from django import forms

from threatledger.accounts.permissions import current_organisation
from threatledger.controls.models import Control
from threatledger.core.forms import DATE, org_users, scoped_business_units, style_form
from threatledger.risks.services import visible_assets
from threatledger.vendors.services import visible_entities

from .models import BusinessProcess


class ProcessForm(forms.ModelForm):
    assets: forms.ModelMultipleChoiceField = forms.ModelMultipleChoiceField(
        queryset=None, required=False, widget=forms.SelectMultiple(attrs={"size": 5})
    )
    vendors: forms.ModelMultipleChoiceField = forms.ModelMultipleChoiceField(
        queryset=None, required=False, widget=forms.SelectMultiple(attrs={"size": 4})
    )
    depends_on: forms.ModelMultipleChoiceField = forms.ModelMultipleChoiceField(
        queryset=None,
        required=False,
        widget=forms.SelectMultiple(attrs={"size": 4}),
        label="Depends on processes",
    )
    recovery_controls: forms.ModelMultipleChoiceField = forms.ModelMultipleChoiceField(
        queryset=None,
        required=False,
        widget=forms.SelectMultiple(attrs={"size": 4}),
        help_text="Backups, failover, DR site, manual fallback.",
    )

    class Meta:
        model = BusinessProcess
        fields = [
            "name",
            "owner",
            "business_unit",
            "status",
            "mtpd_hours",
            "rto_hours",
            "rpo_hours",
            "last_exercised_on",
            "last_exercise_result",
            "peak_periods",
            "description",
            "mbco",
            "workaround",
            "recovery_strategy",
        ]
        widgets = {
            "last_exercised_on": DATE,
            "description": forms.Textarea(attrs={"rows": 3}),
            "mbco": forms.Textarea(attrs={"rows": 2}),
            "workaround": forms.Textarea(attrs={"rows": 2}),
            "recovery_strategy": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        org = current_organisation(user)
        f = self.fields
        f["owner"].queryset = org_users(user)  # type: ignore[attr-defined]
        f["business_unit"].queryset = scoped_business_units(user)  # type: ignore[attr-defined]
        f["assets"].queryset = visible_assets(user)  # type: ignore[attr-defined]
        f["vendors"].queryset = visible_entities(user)  # type: ignore[attr-defined]
        others = BusinessProcess.objects.filter(organisation=org)
        if self.instance.pk:
            others = others.exclude(pk=self.instance.pk)
        f["depends_on"].queryset = others  # type: ignore[attr-defined]
        f["recovery_controls"].queryset = Control.objects.filter(organisation=org).live()  # type: ignore[attr-defined]
        if self.instance.pk:
            for name in ("assets", "vendors", "depends_on", "recovery_controls"):
                self.initial[name] = list(getattr(self.instance, name).all())
        style_form(self)
