"""EBIOS RM study workbook (one sheet per workshop), formula-injection safe."""

from __future__ import annotations

import io
from typing import Any

from threatledger.risks.exports import neutralise

from . import services
from .models import Study


def workbook(study: Study) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font

    sheets: dict[str, tuple[list[str], list[list[Any]]]] = {
        "W1 Business values": (
            ["Business value", "Process", "Supporting assets", "Description"],
            [
                [
                    v.name,
                    str(v.process or ""),
                    "; ".join(a.name for a in v.assets.all()),
                    v.description,
                ]
                for v in study.values.all()
            ],
        ),
        "W1 Feared events": (
            ["Business value", "Feared event", "Gravity", "Impacts"],
            [
                [str(f.value), f.description, f.get_gravity_display(), f.impacts]
                for f in study.feared_events.select_related("value")
            ],
        ),
        "W2 Risk origins": (
            [
                "Risk origin",
                "Target objective",
                "ATT&CK group",
                "Motivation",
                "Resources",
                "Activity",
                "Pertinence",
                "Retained",
            ],
            [
                [
                    o.get_source_display(),
                    o.objective,
                    str(o.group or ""),
                    o.motivation,
                    o.resources,
                    o.activity,
                    o.pertinence,
                    o.retained,
                ]
                for o in study.origins.select_related("group")
            ],
        ),
        "W3 Ecosystem": (
            [
                "Stakeholder",
                "Category",
                "Dependency",
                "Penetration",
                "Maturity",
                "Trust",
                "Threat level",
                "Zone",
            ],
            [
                [
                    s.name,
                    s.get_category_display(),
                    s.dependency,
                    s.penetration,
                    s.maturity,
                    s.trust,
                    s.threat_level,
                    s.zone,
                ]
                for s in study.stakeholders.all()
            ],
        ),
        "W3 Strategic scenarios": (
            ["Scenario", "Risk origin", "Attack path", "Feared events", "Stakeholders", "Gravity"],
            [
                [
                    s.name,
                    str(s.origin),
                    s.attack_path,
                    "; ".join(f.description for f in s.feared_events.all()),
                    "; ".join(x.name for x in s.stakeholders.all()),
                    services.scenario_gravity(s),
                ]
                for s in study.strategic.select_related("origin")
            ],
        ),
    }
    views = services.operational_views(study)
    sheets["W4 Operational scenarios"] = (
        [
            "Scenario",
            "Strategic scenario",
            "ATT&CK techniques",
            "Covered",
            "Partial",
            "Gap",
            "Likelihood",
            "Gravity",
            "Risk level",
        ],
        [
            [
                v.scenario.name,
                str(v.scenario.strategic),
                ", ".join(t.attack_id for t in v.scenario.techniques.all()),
                v.covered,
                v.partial,
                v.gap,
                v.scenario.likelihood,
                v.gravity,
                f"{v.score} ({v.band})",
            ]
            for v in views
        ],
    )
    sheets["W5 Treatment"] = (
        ["Scenario", "Risk level", "Treatment", "Measures", "Residual level", "Register risk"],
        [
            [
                v.scenario.name,
                f"{v.score} ({v.band})",
                v.scenario.get_treatment_display(),
                "; ".join(c.ref for c in v.scenario.measures.all()),
                f"{v.residual_score} ({v.residual_band})" if v.residual_score else "",
                v.scenario.risk.ref if v.scenario.risk else "",
            ]
            for v in views
        ],
    )
    wb = Workbook()
    wb.remove(wb.active)
    info = wb.create_sheet("Study")
    info.append(["Study", f"{study.ref} {study.name}"])
    info.append(["Scope", neutralise(study.scope)])
    info.append(["Baseline", "; ".join(f.name for f in study.baseline_frameworks.all())])
    info.append(["Baseline gaps", neutralise(study.baseline_gaps)])
    for title, (header, rows) in sheets.items():
        ws = wb.create_sheet(title[:31])
        ws.append(header)
        for cell in ws[1]:
            cell.font = Font(bold=True)
        for row in rows:
            ws.append([neutralise(v) for v in row])
    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()
