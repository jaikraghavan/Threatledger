"""Compliance inferred through requirement mappings (NIST OLIR set relationships). Pure.

A mapping says how requirement X relates to requirement Y. When Y has no control of its own, the
status of X (derived from X's controls) tells us something about Y:

- X *equal* to Y, or X *superset* of Y: X met → Y met; X partial → Y partial.
- X *subset* of Y, or X *intersects* Y: X met or partial → Y partial (it covers only part of Y).
- not_related: nothing.
- X with controls but none implemented (gap) → Y gap; X with no control at all → nothing.

Mappings work in both directions: reading a stored X→Y mapping from Y's side swaps subset and
superset. Inference is one hop only (no chains), so it never depends on evaluation order.
"""

from __future__ import annotations

from collections.abc import Iterable

from .compliance import ReqStatus

REVERSE = {
    "equal": "equal",
    "subset": "superset",
    "superset": "subset",
    "intersect": "intersect",
    "not_related": "not_related",
}
_RANK = {ReqStatus.MET: 3, ReqStatus.PARTIAL: 2, ReqStatus.GAP: 1}


def contribution(relationship: str, status: ReqStatus) -> ReqStatus | None:
    """What a counterpart with ``status`` (relationship = counterpart vs target) implies."""
    if relationship == "not_related" or status == ReqStatus.NO_CONTROL:
        return None
    if status == ReqStatus.GAP:
        return ReqStatus.GAP
    if relationship in ("equal", "superset"):
        return status
    return ReqStatus.PARTIAL  # subset / intersect: at most partial coverage


def best(contributions: Iterable[ReqStatus | None]) -> ReqStatus | None:
    found = [c for c in contributions if c is not None]
    return max(found, key=_RANK.__getitem__) if found else None


def summary_with(
    summary_statuses: dict[int, ReqStatus], inferred: dict[int, ReqStatus]
) -> dict[int, ReqStatus]:
    """Requirement statuses where 'no control' is replaced by the inferred status, if any."""
    return {
        rid: inferred.get(rid, status) if status == ReqStatus.NO_CONTROL else status
        for rid, status in summary_statuses.items()
    }
