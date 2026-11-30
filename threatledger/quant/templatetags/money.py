from __future__ import annotations

from typing import Any

from django import template

register = template.Library()


@register.filter
def money(value: Any) -> str:
    """Compact currency amounts: 1.2M, 340k, 900."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "—"
    sign = "-" if v < 0 else ""
    v = abs(v)
    if v >= 1_000_000:
        return f"{sign}{v / 1_000_000:.1f}M"
    if v >= 10_000:
        return f"{sign}{v / 1_000:.0f}k"
    if v >= 1_000:
        return f"{sign}{v / 1_000:.1f}k"
    return f"{sign}{v:.0f}"


@register.filter
def pct(value: Any) -> str:
    try:
        return f"{100 * float(value):.1f}%"
    except (TypeError, ValueError):
        return "—"
