"""Starting points for common scenarios. Indicative orders of magnitude for a mid-size
organisation only: replace them with your own data (incident history, insurance, industry
reports) and record the source in the scenario's rationale."""

from __future__ import annotations

PRESETS: dict[str, dict[str, float | str]] = {
    "ransomware": {
        "label": "Ransomware with operational outage",
        "freq_low": 0.05,
        "freq_mode": 0.15,
        "freq_high": 0.5,
        "loss_low": 250_000,
        "loss_mode": 1_200_000,
        "loss_high": 6_000_000,
    },
    "data_breach": {
        "label": "Personal data breach (customer records)",
        "freq_low": 0.1,
        "freq_mode": 0.3,
        "freq_high": 1.0,
        "loss_low": 50_000,
        "loss_mode": 400_000,
        "loss_high": 3_000_000,
    },
    "bec": {
        "label": "Business email compromise / payment fraud",
        "freq_low": 0.5,
        "freq_mode": 1.5,
        "freq_high": 4,
        "loss_low": 5_000,
        "loss_mode": 60_000,
        "loss_high": 500_000,
    },
    "ddos": {
        "label": "DDoS on customer-facing services",
        "freq_low": 0.5,
        "freq_mode": 2,
        "freq_high": 6,
        "loss_low": 2_000,
        "loss_mode": 25_000,
        "loss_high": 200_000,
    },
    "insider": {
        "label": "Insider data theft",
        "freq_low": 0.02,
        "freq_mode": 0.1,
        "freq_high": 0.3,
        "loss_low": 20_000,
        "loss_mode": 250_000,
        "loss_high": 2_000_000,
    },
    "cloud_outage": {
        "label": "Critical cloud/SaaS provider outage",
        "freq_low": 0.2,
        "freq_mode": 0.6,
        "freq_high": 2,
        "loss_low": 10_000,
        "loss_mode": 120_000,
        "loss_high": 900_000,
    },
}
PRESET_CHOICES = [("", "Custom")] + [(k, str(v["label"])) for k, v in PRESETS.items()]
FIELDS = ("freq_low", "freq_mode", "freq_high", "loss_low", "loss_mode", "loss_high")
