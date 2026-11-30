from __future__ import annotations

from typing import Any

from django import forms

from threatledger.accounts.permissions import current_organisation
from threatledger.attack.models import Group, Technique
from threatledger.controls.models import Control
from threatledger.core.forms import org_users, style_form
from threatledger.frameworks.models import Framework
from threatledger.resilience.services import visible_processes
from threatledger.risks.services import visible_assets
from threatledger.vendors.services import visible_entities

from .models import (
    BusinessValue,
    FearedEvent,
    OperationalScenario,
    RiskOrigin,
    Stakeholder,
    StrategicScenario,
    Study,
)


class StudyForm(forms.ModelForm):
    baseline_frameworks: forms.ModelMultipleChoiceField = forms.ModelMultipleChoiceField(
        queryset=Framework.objects.order_by("name"),
        required=False,
        widget=forms.CheckboxSelectMultiple,
        label="Security baseline (frameworks applied)",
    )

    class Meta:
        model = Study
        fields = ["name", "owner", "scope", "baseline_gaps"]
        widgets = {
            "scope": forms.Textarea(attrs={"rows": 3}),
            "baseline_gaps": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["owner"].queryset = org_users(user)  # type: ignore[attr-defined]
        if self.instance.pk:
            self.initial["baseline_frameworks"] = list(self.instance.baseline_frameworks.all())
        style_form(self)


class _ItemForm(forms.ModelForm):
    def __init__(self, *args: Any, study: Study, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.study, self.user = study, user
        self.setup()
        style_form(self)

    def setup(self) -> None:  # pragma: no cover - overridden
        pass

    def split(self) -> tuple[dict[str, Any], dict[str, Any]]:
        data = dict(self.cleaned_data)
        m2m = {
            k: data.pop(k)
            for k in list(data)
            if isinstance(self.fields[k], forms.ModelMultipleChoiceField)
        }
        return data, m2m


class ValueForm(_ItemForm):
    class Meta:
        model = BusinessValue
        fields = ["name", "process", "assets", "description"]
        widgets = {
            "assets": forms.SelectMultiple(attrs={"size": 4}),
            "description": forms.Textarea(attrs={"rows": 2}),
        }

    def setup(self) -> None:
        self.fields["process"].queryset = visible_processes(self.user)  # type: ignore[attr-defined]
        self.fields["assets"].queryset = visible_assets(self.user)  # type: ignore[attr-defined]


class FearedForm(_ItemForm):
    class Meta:
        model = FearedEvent
        fields = ["value", "description", "gravity", "impacts"]
        widgets = {"impacts": forms.Textarea(attrs={"rows": 2})}

    def setup(self) -> None:
        self.fields["value"].queryset = self.study.values.all()  # type: ignore[attr-defined]


class OriginForm(_ItemForm):
    class Meta:
        model = RiskOrigin
        fields = ["source", "objective", "group", "motivation", "resources", "activity", "retained"]

    def setup(self) -> None:
        self.fields["group"].queryset = Group.objects.filter(is_revoked=False).order_by("name")  # type: ignore[attr-defined]


class StakeholderForm(_ItemForm):
    class Meta:
        model = Stakeholder
        fields = ["name", "category", "entity", "dependency", "penetration", "maturity", "trust"]

    def setup(self) -> None:
        self.fields["entity"].queryset = visible_entities(self.user)  # type: ignore[attr-defined]
        self.fields["entity"].label = "Vendor record"


class StrategicForm(_ItemForm):
    class Meta:
        model = StrategicScenario
        fields = ["name", "origin", "feared_events", "stakeholders", "attack_path"]
        widgets = {
            "feared_events": forms.SelectMultiple(attrs={"size": 4}),
            "stakeholders": forms.SelectMultiple(attrs={"size": 4}),
            "attack_path": forms.Textarea(attrs={"rows": 2}),
        }

    def setup(self) -> None:
        self.fields["origin"].queryset = self.study.origins.filter(retained=True)  # type: ignore[attr-defined]
        self.fields["feared_events"].queryset = self.study.feared_events.all()  # type: ignore[attr-defined]
        self.fields["stakeholders"].queryset = self.study.stakeholders.all()  # type: ignore[attr-defined]


class OperationalForm(_ItemForm):
    class Meta:
        model = OperationalScenario
        fields = ["name", "strategic", "likelihood", "techniques", "description"]
        widgets = {
            "techniques": forms.SelectMultiple(attrs={"size": 8}),
            "description": forms.Textarea(attrs={"rows": 2}),
        }
        labels = {"techniques": "ATT&CK techniques (attack sequence)"}

    def setup(self) -> None:
        self.fields["strategic"].queryset = self.study.strategic.all()  # type: ignore[attr-defined]
        self.fields["techniques"].queryset = Technique.objects.active().order_by("attack_id")  # type: ignore[attr-defined]


class TreatmentForm(forms.ModelForm):
    class Meta:
        model = OperationalScenario
        fields = ["likelihood", "treatment", "measures", "residual_likelihood", "residual_gravity"]
        widgets = {"measures": forms.SelectMultiple(attrs={"size": 6})}
        labels = {"measures": "Security measures (controls)"}

    def __init__(self, *args: Any, user: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["measures"].queryset = Control.objects.filter(  # type: ignore[attr-defined]
            organisation=current_organisation(user)
        ).live()
        style_form(self)


FORMS: dict[str, type[_ItemForm]] = {
    "value": ValueForm,
    "feared": FearedForm,
    "origin": OriginForm,
    "stakeholder": StakeholderForm,
    "strategic": StrategicForm,
    "operational": OperationalForm,
}
