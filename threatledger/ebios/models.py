"""EBIOS Risk Manager (ANSSI, 2018) studies: five workshops.

Scales follow the method (1–4). Derived on read, never stored: risk-origin pertinence,
stakeholder threat level and zone, strategic-scenario gravity, operational risk level and the
ATT&CK coverage of each operational scenario.
"""

from __future__ import annotations

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from threatledger.attack.models import Group, Technique
from threatledger.controls.models import Control
from threatledger.core.models import TimeStampedModel
from threatledger.frameworks.models import Framework
from threatledger.org.models import Organisation
from threatledger.resilience.models import BusinessProcess
from threatledger.risks.models import Asset, Risk
from threatledger.vendors.models import Entity

SCALE = [MinValueValidator(1), MaxValueValidator(4)]
GRAVITY = [(1, "G1 Minor"), (2, "G2 Significant"), (3, "G3 Serious"), (4, "G4 Critical")]
LIKELIHOOD = [(1, "V1 Unlikely"), (2, "V2 Likely"), (3, "V3 Very likely"), (4, "V4 Near certain")]
LEVEL = [(1, "1 Low"), (2, "2 Moderate"), (3, "3 High"), (4, "4 Very high")]


class Study(TimeStampedModel):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name="+")
    ref = models.CharField(max_length=16, editable=False)
    name = models.CharField(max_length=200)
    scope = models.TextField(help_text="Object of the study, perimeter and timeframe.")
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )
    baseline_frameworks = models.ManyToManyField(
        Framework, blank=True, related_name="+", help_text="Security baseline applied (workshop 1)."
    )
    baseline_gaps = models.TextField("baseline gaps and justification", blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name_plural = "studies"
        constraints = [
            models.UniqueConstraint(fields=["organisation", "ref"], name="uniq_ebios_ref"),
        ]

    def __str__(self) -> str:
        return f"{self.ref} {self.name}"


class BusinessValue(models.Model):
    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="values")
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    process = models.ForeignKey(
        BusinessProcess, null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )
    assets = models.ManyToManyField(Asset, blank=True, related_name="+")

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name


class FearedEvent(models.Model):
    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="feared_events")
    value = models.ForeignKey(BusinessValue, on_delete=models.CASCADE, related_name="feared_events")
    description = models.CharField(max_length=300)
    impacts = models.TextField(blank=True)
    gravity = models.PositiveSmallIntegerField(choices=GRAVITY, validators=SCALE, default=2)

    class Meta:
        ordering = ["-gravity", "id"]

    def __str__(self) -> str:
        return self.description


class RiskOrigin(models.Model):
    """A risk origin / target objective pair (workshop 2)."""

    class Source(models.TextChoices):
        STATE = "state", "State-sponsored"
        CRIME = "crime", "Organised crime"
        TERRORIST = "terrorist", "Terrorist"
        ACTIVIST = "activist", "Activist"
        COMPETITOR = "competitor", "Competitor"
        INSIDER = "insider", "Malicious insider"
        AMATEUR = "amateur", "Amateur / opportunist"
        AVENGER = "avenger", "Avenger"

    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="origins")
    source = models.CharField(max_length=16, choices=Source.choices)
    objective = models.CharField(max_length=300, help_text="Target objective, e.g. extortion.")
    group = models.ForeignKey(
        Group,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        help_text="Optional ATT&CK group that typifies this risk origin.",
    )
    motivation = models.PositiveSmallIntegerField(choices=LEVEL, validators=SCALE, default=2)
    resources = models.PositiveSmallIntegerField(choices=LEVEL, validators=SCALE, default=2)
    activity = models.PositiveSmallIntegerField(choices=LEVEL, validators=SCALE, default=2)
    retained = models.BooleanField(default=True)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"{self.get_source_display()} → {self.objective}"

    @property
    def pertinence(self) -> int:
        return round((self.motivation + self.resources + self.activity) / 3)


class Stakeholder(models.Model):
    """An ecosystem stakeholder (workshop 3)."""

    class Category(models.TextChoices):
        CLIENT = "client", "Client"
        PARTNER = "partner", "Partner"
        PROVIDER = "provider", "Provider"
        INTERNAL = "internal", "Internal"

    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="stakeholders")
    name = models.CharField(max_length=200)
    category = models.CharField(max_length=16, choices=Category.choices, default=Category.PROVIDER)
    entity = models.ForeignKey(
        Entity, null=True, blank=True, on_delete=models.PROTECT, related_name="+"
    )
    dependency = models.PositiveSmallIntegerField(validators=SCALE, default=2)
    penetration = models.PositiveSmallIntegerField(validators=SCALE, default=2)
    maturity = models.PositiveSmallIntegerField("cyber maturity", validators=SCALE, default=2)
    trust = models.PositiveSmallIntegerField(validators=SCALE, default=2)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name

    @property
    def threat_level(self) -> float:
        return round((self.dependency * self.penetration) / (self.maturity * self.trust), 2)

    @property
    def zone(self) -> str:
        """Danger ≥ 2.5, control ≥ 0.9, otherwise watch (indicative thresholds)."""
        level = self.threat_level
        return "danger" if level >= 2.5 else "control" if level >= 0.9 else "watch"


class StrategicScenario(models.Model):
    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="strategic")
    origin = models.ForeignKey(RiskOrigin, on_delete=models.PROTECT, related_name="scenarios")
    name = models.CharField(max_length=200)
    attack_path = models.TextField(help_text="How the risk origin reaches the business values.")
    feared_events = models.ManyToManyField(FearedEvent, related_name="scenarios")
    stakeholders = models.ManyToManyField(Stakeholder, blank=True, related_name="scenarios")

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name


class Treatment(models.TextChoices):
    REDUCE = "reduce", "Reduce"
    ACCEPT = "accept", "Accept"
    TRANSFER = "transfer", "Transfer"
    AVOID = "avoid", "Avoid"


class OperationalScenario(models.Model):
    study = models.ForeignKey(Study, on_delete=models.CASCADE, related_name="operational")
    strategic = models.ForeignKey(
        StrategicScenario, on_delete=models.CASCADE, related_name="operational"
    )
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    techniques = models.ManyToManyField(Technique, blank=True, related_name="+")
    likelihood = models.PositiveSmallIntegerField(choices=LIKELIHOOD, validators=SCALE, default=2)
    treatment = models.CharField(max_length=16, choices=Treatment.choices, blank=True)
    measures = models.ManyToManyField(Control, blank=True, related_name="+")
    residual_likelihood = models.PositiveSmallIntegerField(
        choices=LIKELIHOOD, validators=SCALE, null=True, blank=True
    )
    residual_gravity = models.PositiveSmallIntegerField(
        choices=GRAVITY, validators=SCALE, null=True, blank=True
    )
    risk = models.ForeignKey(
        Risk, null=True, blank=True, on_delete=models.PROTECT, related_name="ebios_scenarios"
    )

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name
