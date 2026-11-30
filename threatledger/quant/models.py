"""Quantified loss scenarios and treatment options. Simulation results are derived on read."""

from __future__ import annotations

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from threatledger.controls.models import Control
from threatledger.core.models import TimeStampedModel
from threatledger.org.models import Organisation
from threatledger.risks.models import Risk

PERCENT = [MinValueValidator(0), MaxValueValidator(100)]


class Scenario(TimeStampedModel):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name="+")
    ref = models.CharField(max_length=16, editable=False)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    risk = models.ForeignKey(
        Risk, null=True, blank=True, on_delete=models.PROTECT, related_name="quant_scenarios"
    )
    currency = models.CharField(max_length=3, default="EUR")
    freq_low = models.FloatField("frequency: minimum (events/year)")
    freq_mode = models.FloatField("frequency: most likely")
    freq_high = models.FloatField("frequency: maximum")
    loss_low = models.FloatField("loss per event: minimum")
    loss_mode = models.FloatField("loss per event: most likely")
    loss_high = models.FloatField("loss per event: maximum")
    iterations = models.PositiveIntegerField(
        default=5000, validators=[MinValueValidator(100), MaxValueValidator(50_000)]
    )
    rationale = models.TextField(blank=True, help_text="Where the estimates come from.")

    class Meta:
        ordering = ["ref"]
        constraints = [
            models.UniqueConstraint(fields=["organisation", "ref"], name="uniq_quant_ref"),
            models.CheckConstraint(
                condition=models.Q(freq_low__gte=0)
                & models.Q(freq_mode__gte=models.F("freq_low"))
                & models.Q(freq_high__gte=models.F("freq_mode")),
                name="quant_frequency_ordered",
            ),
            models.CheckConstraint(
                condition=models.Q(loss_low__gte=0)
                & models.Q(loss_mode__gte=models.F("loss_low"))
                & models.Q(loss_high__gte=models.F("loss_mode")),
                name="quant_loss_ordered",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.ref} {self.name}"


class Treatment(models.Model):
    scenario = models.ForeignKey(Scenario, on_delete=models.CASCADE, related_name="treatments")
    name = models.CharField(max_length=200)
    control = models.ForeignKey(
        Control, null=True, blank=True, on_delete=models.PROTECT, related_name="quant_treatments"
    )
    annual_cost = models.FloatField(default=0, validators=[MinValueValidator(0)])
    frequency_reduction = models.FloatField(
        "frequency reduction (%)", default=0, validators=PERCENT
    )
    loss_reduction = models.FloatField(
        "loss per event reduction (%)", default=0, validators=PERCENT
    )
    notes = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ["scenario", "id"]

    def __str__(self) -> str:
        return f"{self.scenario.ref} · {self.name}"
