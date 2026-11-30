from __future__ import annotations

from typing import Any

from django import forms

from threatledger.accounts.permissions import current_organisation
from threatledger.controls.models import Control
from threatledger.core.forms import style_form
from threatledger.risks.services import visible_risks

from .models import Scenario, Treatment
from .presets import PRESET_CHOICES


class ScenarioForm(forms.ModelForm):
    preset = forms.ChoiceField(
        choices=PRESET_CHOICES,
        required=False,
        help_text="Fills the ranges below with indicative values you can then adjust.",
    )

    class Meta:
        model = Scenario
        fields = [
            "name",
            "risk",
            "currency",
            "iterations",
            "freq_low",
            "freq_mode",
            "freq_high",
            "loss_low",
            "loss_mode",
            "loss_high",
            "description",
            "rationale",
        ]
        widgets = {
            "description": forms.Textarea(attrs={"rows": 2}),
            "rationale": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["risk"].queryset = visible_risks(user).live()  # type: ignore[attr-defined]
        if self.instance.pk:
            del self.fields["preset"]
        style_form(self)


class TreatmentForm(forms.ModelForm):
    class Meta:
        model = Treatment
        fields = [
            "name",
            "control",
            "annual_cost",
            "frequency_reduction",
            "loss_reduction",
            "notes",
        ]

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["control"].queryset = Control.objects.filter(  # type: ignore[attr-defined]
            organisation=current_organisation(user)
        ).live()
        style_form(self)
