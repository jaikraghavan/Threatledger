"""Business impact analysis (ISO 22301 §8.2.2): processes, impact over time, recovery targets.

Inputs are stored (impact ratings, MTPD/RTO/RPO, dependencies). The suggested MTPD, criticality
tier and dependency gaps are derived on read (``analysis.py``).
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from threatledger.controls.models import Control
from threatledger.core.models import TimeStampedModel
from threatledger.org.models import BusinessUnit, Organisation
from threatledger.risks.models import Asset
from threatledger.vendors.models import Entity

IMPACT_CATEGORIES = [
    ("financial", "Financial"),
    ("operational", "Operational"),
    ("customer", "Customers"),
    ("legal", "Legal & regulatory"),
    ("reputational", "Reputational"),
    ("safety", "Health & safety"),
]
# (key, label, hours)
HORIZONS = [
    ("4h", "4 hours", 4),
    ("24h", "1 day", 24),
    ("72h", "3 days", 72),
    ("1w", "1 week", 168),
    ("1m", "1 month", 720),
]
HORIZON_HOURS = {key: hours for key, _, hours in HORIZONS}
IMPACT_LEVELS = [
    (0, "None"),
    (1, "Minimal"),
    (2, "Minor"),
    (3, "Moderate"),
    (4, "Major"),
    (5, "Severe"),
]


class ProcessStatus(models.TextChoices):
    ACTIVE = "active", "Active"
    RETIRED = "retired", "Retired"


class ExerciseResult(models.TextChoices):
    PASSED = "passed", "Met objectives"
    PARTIAL = "partial", "Partly met"
    FAILED = "failed", "Did not meet objectives"


class BusinessProcess(TimeStampedModel):
    organisation = models.ForeignKey(Organisation, on_delete=models.CASCADE, related_name="+")
    ref = models.CharField(max_length=16, editable=False)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="owned_processes",
    )
    business_unit = models.ForeignKey(
        BusinessUnit, null=True, blank=True, on_delete=models.PROTECT, related_name="processes"
    )
    status = models.CharField(
        max_length=16, choices=ProcessStatus.choices, default=ProcessStatus.ACTIVE
    )
    mtpd_hours = models.PositiveIntegerField(
        "MTPD (hours)",
        null=True,
        blank=True,
        help_text="Maximum tolerable period of disruption, as agreed by the process owner.",
    )
    rto_hours = models.PositiveIntegerField(
        "RTO (hours)", null=True, blank=True, help_text="Recovery time objective."
    )
    rpo_hours = models.PositiveIntegerField(
        "RPO (hours)", null=True, blank=True, help_text="Maximum acceptable data loss."
    )
    mbco = models.TextField(
        "minimum business continuity objective",
        blank=True,
        help_text="The minimum service level to run at during disruption.",
    )
    peak_periods = models.CharField(max_length=300, blank=True)
    workaround = models.TextField(blank=True, help_text="Manual workaround while systems are down.")
    recovery_strategy = models.TextField(blank=True)
    assets = models.ManyToManyField(Asset, blank=True, related_name="processes")
    vendors = models.ManyToManyField(Entity, blank=True, related_name="processes")
    depends_on = models.ManyToManyField(
        "self", blank=True, symmetrical=False, related_name="dependants"
    )
    recovery_controls = models.ManyToManyField(
        Control,
        blank=True,
        related_name="processes",
        help_text="Controls recovery relies on (backups, failover, DR site…).",
    )
    last_exercised_on = models.DateField(null=True, blank=True)
    last_exercise_result = models.CharField(
        max_length=16, choices=ExerciseResult.choices, blank=True
    )

    class Meta:
        ordering = ["ref"]
        verbose_name_plural = "business processes"
        constraints = [
            models.UniqueConstraint(fields=["organisation", "ref"], name="uniq_process_ref"),
            models.CheckConstraint(
                condition=models.Q(rto_hours__isnull=True)
                | models.Q(mtpd_hours__isnull=True)
                | models.Q(rto_hours__lte=models.F("mtpd_hours")),
                name="process_rto_within_mtpd",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.ref} {self.name}"


class Impact(models.Model):
    """How bad an outage of ``process`` gets in ``category`` after ``horizon``."""

    process = models.ForeignKey(BusinessProcess, on_delete=models.CASCADE, related_name="impacts")
    category = models.CharField(max_length=16, choices=IMPACT_CATEGORIES)
    horizon = models.CharField(max_length=4, choices=[(k, label) for k, label, _ in HORIZONS])
    level = models.PositiveSmallIntegerField(choices=IMPACT_LEVELS, default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["process", "category", "horizon"], name="uniq_process_impact"
            ),
            models.CheckConstraint(condition=models.Q(level__lte=5), name="impact_level_0_5"),
        ]

    def __str__(self) -> str:
        return f"{self.process.ref} {self.category}@{self.horizon}={self.level}"
