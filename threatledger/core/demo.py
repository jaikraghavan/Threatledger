"""Demo data loader (data/demo/demo.yaml). Idempotent; everything goes through the services,
so the audit log, score history and segregation-of-duties rules apply as in real use."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from threatledger.accounts.models import User
from threatledger.attack.models import Technique
from threatledger.controls import services as control_services
from threatledger.controls.models import Control
from threatledger.org.models import BusinessUnit, Organisation

DEMO_FILE = Path(settings.BASE_DIR) / "data" / "demo" / "demo.yaml"


@dataclass
class DemoReport:
    assets: int = 0
    risks: int = 0
    technique_links: int = 0
    missing_techniques: set[str] = field(default_factory=set)
    acceptances: int = 0
    evidence: int = 0
    tests: int = 0
    audits: int = 0
    findings: int = 0
    exceptions: int = 0
    policies: int = 0
    tasks: int = 0
    questionnaires: int = 0
    vendors: int = 0
    processing: int = 0
    incidents: int = 0
    processes: int = 0
    quant: int = 0
    ebios: int = 0
    libraries: int = 0
    access: int = 0


def _days(n: int | None) -> Any:
    return None if n is None else timezone.localdate() + timedelta(days=n)


@transaction.atomic
def seed_demo(org: Organisation, path: Path = DEMO_FILE) -> DemoReport:
    from threatledger.frameworks.services import seed_frameworks
    from threatledger.reporting.services import take_snapshots
    from threatledger.risks import services as risk_services
    from threatledger.risks.models import Asset, Risk, RiskAcceptance

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    report = DemoReport()
    users = {u.username: u for u in User.objects.all()}
    rm, admin = users["riskmanager"], users["admin"]
    if org.name in ("Demo Organisation", ""):
        org.name = data["organisation"]
        org.save(update_fields=["name"])
    bus = {}
    for name in data["business_units"]:
        bus[name], _ = BusinessUnit.objects.get_or_create(organisation=org, name=name)

    for name, kind, bu, crit, cls, pii in data["assets"]:
        _, created = Asset.objects.get_or_create(
            organisation=org,
            name=name,
            defaults={
                "kind": kind,
                "business_unit": bus[bu],
                "criticality": crit,
                "data_classification": cls,
                "contains_personal_data": pii,
                "owner": rm,
            },
        )
        report.assets += int(created)
    assets = {a.name: a for a in Asset.objects.filter(organisation=org)}

    control_services.seed_starter_controls(org, user=admin)
    seed_frameworks(org)
    controls = {c.ref: c for c in Control.objects.filter(organisation=org)}
    today = timezone.localdate()
    for ref, (status, eff, owner_name, tested_ago, result) in data["controls"].items():
        c = controls.get(ref)
        if c is None or c.last_tested_at is not None:  # already set up (idempotent)
            continue
        c.status, c.effectiveness = status, eff
        c.owner = users.get(owner_name) if owner_name else None
        c.save(update_fields=["status", "effectiveness", "owner", "updated_at"])
        if tested_ago is not None and result:
            control_services.record_test(
                c,
                user=admin,
                tested_on=today - timedelta(days=tested_ago),
                method="inspection",
                result=result,
                notes="Demo test record.",
            )
            report.tests += 1
    for ref, title, url, valid in data["evidence"]:
        c = controls.get(ref)
        if c and not c.evidence.filter(title=title).exists():
            control_services.add_link_evidence(
                c, user=admin, url=url, title=title, valid_until=_days(valid)
            )
            report.evidence += 1

    techniques = {t.attack_id: t for t in Technique.objects.active()}
    existing = set(Risk.objects.filter(organisation=org).values_list("title", flat=True))
    for item in data["risks"]:
        if item["title"] in existing:
            continue
        risk = risk_services.create_risk(
            user=rm,
            data={
                "title": item["title"],
                "scenario": item["scenario"],
                "category": item["category"],
                "business_unit": bus[item["bu"]],
                "owner": users.get(item["owner"], rm),
                "inherent_likelihood": item["inherent"][0],
                "inherent_impact": item["inherent"][1],
                "residual_likelihood": item["residual"][0],
                "residual_impact": item["residual"][1],
                "treatment": item["treatment"],
                "status": "open" if item["status"] == "accepted" else item["status"],
                "target_date": _days(item.get("target")),
                "next_review_date": _days(item.get("review")),
            },
            assets=[assets[a] for a in item["assets"]],
            reason="Demo data",
        )
        report.risks += 1
        for tid in item["techniques"]:
            if tid in techniques:
                risk_services.link_technique(risk, techniques[tid], user=rm)
                report.technique_links += 1
            else:
                report.missing_techniques.add(tid)
        for ref in item["controls"]:
            if ref in controls:
                risk_services.link_control(risk, controls[ref], user=rm)
        if item.get("acceptance"):
            state, justification, expires = item["acceptance"]
            acc = risk_services.request_acceptance(
                risk, user=rm, justification=justification, expires_on=_days(expires)
            )
            if state == "approved":
                risk_services.decide_acceptance(
                    acc, user=admin, approve=True, note="Approved at risk committee (demo)."
                )
            report.acceptances += int(isinstance(acc, RiskAcceptance))
    seed_governance(org, data, users, bus, controls, report)
    seed_work(org, data, users, controls, report)
    seed_vendors(org, data, users, assets, report)
    seed_privacy_incidents(org, data, users, controls, report)
    seed_processes(org, data, users, assets, controls, report)
    seed_methods(org, data, users, controls, report)
    seed_libraries(org, data, users, report)
    seed_access(org, users, report)
    take_snapshots(org)
    return report


def seed_governance(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    bus: dict[str, BusinessUnit],
    controls: dict[str, Control],
    report: DemoReport,
) -> None:
    """Phase 8: sub-units, an audit in progress, a campaign, findings, exceptions, policies."""
    from threatledger.audits import services as audit_services
    from threatledger.audits.models import Audit, Campaign
    from threatledger.findings import services as finding_services
    from threatledger.findings.models import Finding, SecurityException
    from threatledger.frameworks.models import Framework, Requirement
    from threatledger.policies import services as policy_services
    from threatledger.policies.models import Policy

    rm, admin, auditor = users["riskmanager"], users["admin"], users.get("auditor", users["admin"])
    for name, parent in data.get("sub_units", []):
        BusinessUnit.objects.get_or_create(
            organisation=org, name=name, defaults={"parent": bus[parent]}
        )
    frameworks = {f.code: f for f in Framework.objects.all()}

    def requirement(fw: Framework, ref: str) -> Requirement | None:
        return Requirement.objects.filter(framework=fw, ref=ref).first()

    iso = frameworks.get("ISO27001-2022")
    for item in data.get("audits", []):
        fw = frameworks.get(item["framework"])
        if fw is None or Audit.objects.filter(organisation=org, name=item["name"]).exists():
            continue
        audit = audit_services.create_audit(
            user=rm,
            data={
                "name": item["name"],
                "framework": fw,
                "lead_auditor": users.get(item.get("lead", "")),
                "due_on": _days(item.get("due")),
                "scope_note": item.get("scope", ""),
            },
        )
        for ref, judgement, maturity, observation in item.get("judgements", []):
            req = requirement(fw, ref)
            if req is not None:
                audit_services.record_judgement(
                    audit,
                    req,
                    user=auditor,
                    judgement=judgement,
                    maturity=maturity,
                    observation=observation,
                )
        if item.get("accept_suggestions"):
            audit_services.accept_suggestions(audit, user=auditor)
        report.audits += 1
    for item in data.get("campaigns", []):
        fw = frameworks.get(item["framework"])
        if fw is None or Campaign.objects.filter(organisation=org, name=item["name"]).exists():
            continue
        audit_services.create_campaign(
            user=rm,
            perimeters=[bus[p] for p in item["perimeters"]],
            data={
                "name": item["name"],
                "framework": fw,
                "starts_on": _days(item["starts"]),
                "due_on": _days(item["due"]),
                "recurrence": item.get("recurrence", "none"),
                "baseline": item.get("baseline", ""),
            },
        )
        report.audits += len(item["perimeters"])

    iso_audit = Audit.objects.filter(organisation=org, framework=iso).first() if iso else None
    for title, severity, owner, due, status, link in data.get("findings", []):
        if Finding.objects.filter(organisation=org, title=title).exists():
            continue
        fdata: dict[str, Any] = {
            "title": title,
            "severity": severity,
            "owner": users.get(owner),
            "due_on": _days(due),
            "remediation": "",
        }
        if link in controls:
            fdata["control"] = controls[link]
        elif iso_audit is not None and iso is not None:
            fdata.update(audit=iso_audit, requirement=requirement(iso, link))
        finding = finding_services.create_finding(user=auditor, data=fdata)
        if status in ("in_progress", "resolved"):
            owner_user = finding.owner or rm
            finding_services.update_finding(
                finding, user=owner_user, data={"remediation": "Remediation under way (demo)."}
            )
            finding_services.set_finding_status(finding, user=owner_user, status="in_progress")
            if status == "resolved":
                finding_services.set_finding_status(finding, user=owner_user, status="resolved")
        report.findings += 1

    for title, ref, why, compensating, expires, approved in data.get("exceptions", []):
        if SecurityException.objects.filter(organisation=org, title=title).exists():
            continue
        requester = controls[ref].owner or rm if ref in controls else rm
        exc = finding_services.request_exception(
            user=requester,
            controls=[controls[ref]] if ref in controls else [],
            data={
                "title": title,
                "justification": why,
                "compensating_measures": compensating,
                "expires_on": _days(expires),
            },
        )
        if approved:
            approver = admin if requester != admin else rm
            finding_services.decide_exception(
                exc, user=approver, approve=True, note="Approved at risk committee (demo)."
            )
        report.exceptions += 1

    for item in data.get("policies", []):
        if Policy.objects.filter(organisation=org, title=item["title"]).exists():
            continue
        policy = policy_services.create_policy(
            user=rm,
            data={"title": item["title"], "kind": item["kind"], "owner": rm},
            body=item["body"].strip(),
            controls=[controls[c] for c in item.get("controls", []) if c in controls],
        )
        version = policy.versions.get()
        status = item.get("status", "draft")
        if status in ("published", "overdue", "in_review"):
            policy_services.submit_version(version, user=rm)
        if status in ("published", "overdue"):
            policy_services.decide_version(version, user=admin, approve=True)
            if status == "overdue":  # approved 13 months ago: the annual review is overdue
                version.decided_at = timezone.now() - timedelta(days=400)
                version.effective_on = timezone.localdate() - timedelta(days=400)
                version.save(update_fields=["decided_at", "effective_on"])
        report.policies += 1


def seed_work(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    controls: dict[str, Control],
    report: DemoReport,
) -> None:
    """Phase 9: periodic checks, a questionnaire, comments, pending four-eyes approvals."""
    from threatledger.controls.models import ChangeRequestStatus
    from threatledger.org.services import set_workflow
    from threatledger.risks.models import Risk
    from threatledger.work import services as work_services
    from threatledger.work.models import Comment, Questionnaire, Task

    rm, admin = users["riskmanager"], users["admin"]
    for title, who, due, recurrence, ref, needs_evidence, status in data.get("tasks", []):
        if Task.objects.filter(organisation=org, title=title).exists():
            continue
        assignee = users.get(who, rm)
        task = work_services.create_task(
            user=rm,
            data={
                "title": title,
                "due_on": _days(due),
                "recurrence": recurrence,
                "control": controls.get(ref),
                "requires_evidence": needs_evidence and status != "done",
                "priority": "high" if (due or 0) < 0 else "medium",
            },
            assignees=[assignee],
        )
        if status != "todo":
            work_services.set_task_status(
                task, user=assignee, status=status, note="Reviewed; no anomalies (demo)."
            )
        report.tasks += 1
    for item in data.get("questionnaires", []):
        if Questionnaire.objects.filter(organisation=org, title=item["title"]).exists():
            continue
        q = work_services.create_questionnaire(
            user=rm,
            title=item["title"],
            description=item.get("description", ""),
            questions=item["questions"],
        )
        work_services.assign_questionnaire(
            q,
            user=rm,
            respondents=[users[u] for u in item["send_to"] if u in users],
            data={"due_on": _days(item.get("due"))},
        )
        report.questionnaires += 1
    for ref, who, body in data.get("comments", []):
        risk = Risk.objects.filter(organisation=org, ref=ref).first()
        author = users.get(who)
        if risk is None or author is None or Comment.objects.filter(body=body).exists():
            continue
        work_services.add_comment(risk, user=author, body=body)
    flags = data.get("workflow") or {}
    if flags:
        set_workflow(org, user=admin, values=flags)
        org.refresh_from_db()
    pending = data.get("pending") or {}
    if pending.get("evidence"):
        ref, title, url = pending["evidence"]
        c = Control.objects.select_related("organisation").filter(organisation=org, ref=ref).first()
        if c is not None and not c.evidence.filter(title=title).exists():
            control_services.add_link_evidence(
                c, user=users.get("controlowner", admin), url=url, title=title
            )
    if pending.get("change"):
        ref, to_status, reason = pending["change"]
        c = Control.objects.select_related("organisation").filter(organisation=org, ref=ref).first()
        if (
            c is not None
            and c.owner is not None
            and not c.change_requests.filter(status=ChangeRequestStatus.PENDING).exists()
            and c.status != to_status
        ):
            control_services.request_status_change(
                c, user=c.owner, to_status=to_status, reason=reason
            )


VENDOR_QUESTIONS: list[dict[str, Any]] = [
    {
        "text": "Do you hold a current SOC 2 Type II or ISO 27001 certificate?",
        "kind": "yes_no",
        "evidence_required": True,
    },
    {"text": "Is MFA enforced for all administrative access?", "kind": "yes_no"},
    {"text": "Do you notify customers of security incidents within 24 hours?", "kind": "yes_no"},
    {
        "text": "Have you completed an independent penetration test in the last 12 months?",
        "kind": "yes_no",
    },
]


def seed_vendors(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    assets: dict[str, Any],
    report: DemoReport,
) -> None:
    """Phase 10: vendors with services, contracts and external assessments."""
    from datetime import date

    from threatledger.risks.models import Risk
    from threatledger.vendors import services as vendor_services
    from threatledger.vendors.models import Entity
    from threatledger.work import services as work_services
    from threatledger.work.models import Questionnaire

    rm = users["riskmanager"]
    q = Questionnaire.objects.filter(organisation=org, title="Vendor security baseline").first()
    if q is None:
        q = work_services.create_questionnaire(
            user=rm, title="Vendor security baseline", questions=VENDOR_QUESTIONS
        )
    for item in data.get("vendors", []):
        if Entity.objects.filter(organisation=org, name=item["name"]).exists():
            continue
        entity = vendor_services.create_entity(
            user=rm,
            data={
                "name": item["name"],
                "legal_name": item.get("legal_name", ""),
                "tier": item["tier"],
                "ict_provider": item.get("ict", False),
                "data_access": item.get("data", "none"),
                "substitutability": item.get("substitutability", "medium"),
                "exit_plan": item.get("exit_plan", False),
                "lei": item.get("lei", ""),
                "country": item.get("country", ""),
                "owner": rm,
                "security_contact": f"security@{item['name'].split()[0].lower()}.example",
            },
            risks=Risk.objects.filter(organisation=org, ref__in=item.get("risks", [])),
        )
        solutions = []
        for name, kind, function, critical, where, asset_names in item.get("services", []):
            solutions.append(
                vendor_services.add_solution(
                    entity,
                    user=rm,
                    data={
                        "name": name,
                        "ict_service_type": kind,
                        "supported_function": function,
                        "function_is_critical": critical,
                        "data_locations": where,
                    },
                    assets=[assets[a] for a in asset_names if a in assets],
                )
            )
        for title, start, days_left, notice, renew, value, law in item.get("contracts", []):
            vendor_services.create_contract(
                entity,
                user=rm,
                data={
                    "title": title,
                    "start_date": date.fromisoformat(str(start)),
                    "end_date": _days(days_left),
                    "notice_days": notice,
                    "auto_renew": renew,
                    "annual_value": value,
                    "currency": "EUR" if law in ("IE", "NL", "DE") else "GBP",
                    "governing_law": law,
                    "security_clauses": True,
                    "audit_rights": item["tier"] == "critical",
                    "data_processing_agreement": item.get("data") in ("personal", "sensitive"),
                },
                solutions=solutions,
            )
        spec = item.get("assessment")
        if spec:
            _assignment, token = work_services.send_external_assessment(
                entity,
                user=rm,
                questionnaire=q,
                name="Vendor security team",
                email=entity.security_contact,
                due_on=_days(14),
            )
            if spec["status"] in ("submitted", "accepted"):
                link = work_services.resolve_link(token)
                if link is None:  # pragma: no cover - a fresh link always resolves
                    continue
                for question, value in zip(q.questions.all(), spec["answers"], strict=False):
                    work_services.save_external_answer(
                        link,
                        question,
                        value=value,
                        evidence_url="https://trust.example/soc2"
                        if question.evidence_required
                        else "",
                    )
                submitted = work_services.submit_external(link)
                if spec["status"] == "accepted":
                    work_services.review_assignment(submitted, user=users["admin"], accept=True)
        report.vendors += 1


def seed_privacy_incidents(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    controls: dict[str, Control],
    report: DemoReport,
) -> None:
    """Phase 11: records of processing, a DPIA, and incidents with regulatory clocks."""
    from threatledger.incidents import services as incident_services
    from threatledger.incidents.models import Incident
    from threatledger.privacy import services as privacy_services
    from threatledger.privacy.models import Processing
    from threatledger.risks.models import Risk
    from threatledger.vendors.models import Entity

    rm, admin = users["riskmanager"], users["admin"]
    for item in data.get("processing", []):
        if Processing.objects.filter(organisation=org, name=item["name"]).exists():
            continue
        countries, safeguard = item.get("transfer") or ["", ""]
        p = privacy_services.create_processing(
            user=rm,
            data={
                "name": item["name"],
                "purpose": item["purpose"],
                "legal_basis": item["legal_basis"],
                "data_categories": item["categories"],
                "data_subjects": item["subjects"],
                "retention": item["retention"],
                "owner": rm,
                "transfer_countries": countries,
                "transfer_safeguard": safeguard,
                "large_scale": item.get("large_scale", False),
                "systematic_monitoring": item.get("systematic_monitoring", False),
                "automated_decisions": item.get("automated_decisions", False),
            },
            links={
                "processors": Entity.objects.filter(
                    organisation=org, name__in=item.get("processors", [])
                ),
                "controls": [controls[c] for c in item.get("controls", []) if c in controls],
            },
        )
        if item.get("dpia") == "approved":
            dpia = privacy_services.create_dpia(
                p,
                user=rm,
                data={
                    "description": p.purpose,
                    "necessity": (
                        "Location is needed for routing; behaviour scores only for safety coaching."
                    ),
                    "risks_to_individuals": (
                        "Excessive monitoring; use of data for performance management."
                    ),
                    "measures": (
                        "Purpose limitation in policy, 90-day retention, "
                        "access limited to the safety team."
                    ),
                    "residual_risk": "low",
                },
            )
            privacy_services.submit_dpia(dpia, user=rm)
            privacy_services.decide_dpia(dpia, user=admin, approve=True)
        report.processing += 1
    techniques = {t.attack_id: t for t in Technique.objects.active()}
    for item in data.get("incidents", []):
        if Incident.objects.filter(organisation=org, title=item["title"]).exists():
            continue
        aware = timezone.now() - timedelta(hours=item["aware_hours_ago"])
        incident = incident_services.report_incident(
            user=rm,
            data={
                "title": item["title"],
                "description": item["description"],
                "severity": item["severity"],
                "aware_at": aware,
                "owner": rm,
                "personal_data_breach": item.get("personal_data", False),
                "data_subjects_affected": item.get("affected"),
                "regimes": item.get("regimes", []),
                "root_cause": item.get("root_cause", ""),
                "lessons_learned": item.get("lessons", ""),
            },
        )
        incident_services.update_incident(
            incident,
            user=rm,
            data={},
            links={
                "techniques": [
                    techniques[t] for t in item.get("techniques", []) if t in techniques
                ],
                "controls": [controls[c] for c in item.get("controls", []) if c in controls],
                "risks": Risk.objects.filter(organisation=org, ref__in=item.get("risks", [])),
            },
        )
        for kind, hours_ago, text in item.get("timeline", []):
            incident_services.add_entry(
                incident,
                user=rm,
                kind=kind,
                text=text,
                at=timezone.now() - timedelta(hours=hours_ago),
            )
        for regime, step, ref in item.get("filed", []):
            incident_services.record_filing(
                incident,
                user=rm,
                regime=regime,
                step=step,
                reference=ref,
                submitted_at=aware + timedelta(hours=20),
            )
        path = {
            "contained": ["triage", "contained"],
            "closed": ["triage", "contained", "eradicated", "recovered", "closed"],
        }.get(item.get("status", ""), [])
        for status in path:
            incident_services.set_status(incident, user=rm, status=status)
        report.incidents += 1


def seed_processes(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    assets: dict[str, Any],
    controls: dict[str, Control],
    report: DemoReport,
) -> None:
    """Phase 12: business processes with impact grids, targets and dependencies."""
    from threatledger.resilience import services as resilience_services
    from threatledger.resilience.models import HORIZONS, BusinessProcess
    from threatledger.vendors.models import Entity

    rm = users["riskmanager"]
    items = data.get("processes", [])
    created: dict[str, BusinessProcess] = {}
    for item in items:  # first pass: processes
        existing = BusinessProcess.objects.filter(organisation=org, name=item["name"]).first()
        if existing:
            created[item["name"]] = existing
            continue
        exercised = item.get("exercised_days_ago")
        p = resilience_services.create_process(
            user=rm,
            data={
                "name": item["name"],
                "owner": users.get(item.get("owner", ""), rm),
                "mtpd_hours": item.get("mtpd"),
                "rto_hours": item.get("rto"),
                "rpo_hours": item.get("rpo"),
                "workaround": item.get("workaround", ""),
                "last_exercised_on": _days(-exercised) if exercised is not None else None,
                "last_exercise_result": item.get("result", ""),
            },
            links={
                "assets": [assets[a] for a in item.get("assets", []) if a in assets],
                "vendors": Entity.objects.filter(
                    organisation=org, name__in=item.get("vendors", [])
                ),
                "recovery_controls": [
                    controls[c] for c in item.get("controls", []) if c in controls
                ],
            },
        )
        grid = {
            (cat, key): level
            for cat, levels in (item.get("impacts") or {}).items()
            for (key, _, _), level in zip(HORIZONS, levels, strict=False)
        }
        resilience_services.set_impacts(p, user=rm, grid=grid)
        created[item["name"]] = p
        report.processes += 1
    for item in items:  # second pass: dependencies between processes
        upstream = [created[n] for n in item.get("depends_on", []) if n in created]
        if upstream:
            resilience_services.update_process(
                created[item["name"]], user=rm, data={}, links={"depends_on": upstream}
            )


def seed_methods(
    org: Organisation,
    data: dict[str, Any],
    users: dict[str, User],
    controls: dict[str, Control],
    report: DemoReport,
) -> None:
    """Phase 13: quantified scenarios with treatment options and an EBIOS RM study."""
    from threatledger.attack.models import Group
    from threatledger.ebios import services as ebios_services
    from threatledger.ebios.models import Study
    from threatledger.frameworks.models import Framework
    from threatledger.quant import services as quant_services
    from threatledger.quant.models import Scenario
    from threatledger.quant.presets import FIELDS, PRESETS
    from threatledger.resilience.models import BusinessProcess
    from threatledger.risks.models import Risk
    from threatledger.vendors.models import Entity

    rm = users["riskmanager"]
    for item in data.get("quant", []):
        if Scenario.objects.filter(organisation=org, name=item["name"]).exists():
            continue
        preset = PRESETS[item["preset"]]
        s = quant_services.create_scenario(
            user=rm,
            data={
                "name": item["name"],
                "risk": Risk.objects.filter(organisation=org, ref=item.get("risk", "")).first(),
                "rationale": item.get("rationale", ""),
                **{k: float(preset[k]) for k in FIELDS},
            },
        )
        for name, ref, cost, freq_cut, loss_cut in item.get("treatments", []):
            quant_services.add_treatment(
                s,
                user=rm,
                data={
                    "name": name,
                    "control": controls.get(ref) if ref else None,
                    "annual_cost": cost,
                    "frequency_reduction": freq_cut,
                    "loss_reduction": loss_cut,
                },
            )
        report.quant += 1

    spec = data.get("ebios")
    if not spec or Study.objects.filter(organisation=org, name=spec["name"]).exists():
        return
    study = ebios_services.create_study(
        user=rm,
        data={"name": spec["name"], "scope": spec["scope"], "owner": rm},
        baseline=Framework.objects.filter(code__in=spec.get("baseline", [])),
    )
    values = {}
    for name, process in spec["values"]:
        values[name] = ebios_services.add_item(
            study,
            "value",
            user=rm,
            data={
                "name": name,
                "process": BusinessProcess.objects.filter(organisation=org, name=process).first(),
            },
            m2m={},
        )
    feared = {}
    for value, description, gravity in spec["feared"]:
        feared[description] = ebios_services.add_item(
            study,
            "feared",
            user=rm,
            data={"value": values[value], "description": description, "gravity": gravity},
            m2m={},
        )
    origins = {}
    for source, objective, mot, res, act, group in spec["origins"]:
        origins[objective] = ebios_services.add_item(
            study,
            "origin",
            user=rm,
            data={
                "source": source,
                "objective": objective,
                "motivation": mot,
                "resources": res,
                "activity": act,
                "retained": mot >= 3,
                "group": Group.objects.filter(attack_id=group).first() if group else None,
            },
            m2m={},
        )
    holders = {}
    for name, category, dep, pen, mat, trust in spec["stakeholders"]:
        holders[name] = ebios_services.add_item(
            study,
            "stakeholder",
            user=rm,
            data={
                "name": name,
                "category": category,
                "dependency": dep,
                "penetration": pen,
                "maturity": mat,
                "trust": trust,
                "entity": Entity.objects.filter(organisation=org, name=name).first(),
            },
            m2m={},
        )
    strategic = {}
    for name, origin, path, fes, via in spec["strategic"]:
        strategic[name] = ebios_services.add_item(
            study,
            "strategic",
            user=rm,
            data={"name": name, "origin": origins[origin], "attack_path": path},
            m2m={
                "feared_events": [feared[f] for f in fes],
                "stakeholders": [holders[h] for h in via],
            },
        )
    techniques = {t.attack_id: t for t in Technique.objects.active()}
    for name, strat, likelihood, tids, treatment, measures, residual in spec["operational"]:
        op = ebios_services.add_item(
            study,
            "operational",
            user=rm,
            data={"name": name, "strategic": strategic[strat], "likelihood": likelihood},
            m2m={"techniques": [techniques[t] for t in tids if t in techniques]},
        )
        ebios_services.update_operational(
            op,
            user=rm,
            data={"treatment": treatment, "residual_likelihood": residual},
            measures=[controls[c] for c in measures if c in controls],
        )
    report.ebios += 1


def seed_libraries(
    org: Organisation, data: dict[str, Any], users: dict[str, User], report: DemoReport
) -> None:
    """Phase 14: load a few bundled libraries and adopt frameworks."""
    from threatledger.frameworks import libraries
    from threatledger.frameworks import services as fw_services
    from threatledger.frameworks.models import Framework

    state = libraries.loaded_state(libraries.manifest())
    for name in data.get("libraries", []):
        if not state.get(name):
            fw_services.load_bundled_library(name)
            report.libraries += 1
    for code in data.get("adopt", []):
        fw = Framework.objects.filter(code=code).first()
        if fw is not None:
            fw_services.set_adoption(fw, user=users["admin"], adopted=True)


DEMO_CUSTOM_FIELDS = [
    # target, key, label, kind, choices
    ("risk", "cost_centre", "Cost centre", "text", []),
    ("risk", "regulatory_driver", "Regulatory driver", "choice", ["DORA", "NIS2", "GDPR", "None"]),
    ("control", "tooling", "Tooling", "text", []),
]
DEMO_RISK_VALUES = [
    {"cost_centre": "IT-OPS-110", "regulatory_driver": "DORA"},
    {"cost_centre": "SEC-200", "regulatory_driver": "NIS2"},
    {"cost_centre": "FIN-310", "regulatory_driver": "GDPR"},
]


def seed_access(org: Organisation, users: dict[str, User], report: DemoReport) -> None:
    """Phase 15: custom fields with a few values, a custom role and a (disabled) OIDC provider."""
    from threatledger.accounts import admin_services
    from threatledger.accounts.models import CustomRole, IdentityProvider
    from threatledger.org import services as org_services
    from threatledger.org.models import CustomField
    from threatledger.risks import services as risk_services
    from threatledger.risks.models import Risk

    admin, rm = users["admin"], users["riskmanager"]
    for order, (target, key, label, kind, choices) in enumerate(DEMO_CUSTOM_FIELDS):
        if not CustomField.objects.filter(organisation=org, target=target, key=key).exists():
            org_services.save_custom_field(
                None,
                user=admin,
                data={
                    "target": target,
                    "key": key,
                    "label": label,
                    "kind": kind,
                    "choices": choices,
                    "order": order,
                    "active": True,
                },
            )
            report.access += 1
    risks = Risk.objects.filter(organisation=org, custom={}).order_by("ref")[
        : len(DEMO_RISK_VALUES)
    ]
    for risk, values in zip(risks, DEMO_RISK_VALUES, strict=False):
        risk_services.update_risk(risk, user=rm, data={"custom": values}, reason="Demo data")
    if not CustomRole.objects.filter(organisation=org, name="Third-party risk desk").exists():
        admin_services.save_role(
            None,
            user=admin,
            name="Third-party risk desk",
            description="Vendor onboarding and reassessments; read-only elsewhere.",
            caps=[
                "view_dashboard",
                "view_risks",
                "view_controls",
                "view_vendors",
                "manage_vendors",
            ],
        )
        report.access += 1
    if not IdentityProvider.objects.filter(slug="halcyon-entra").exists():
        env_name = "OIDC_HALCYON_SECRET"  # the variable's name only; no secret is set here
        admin_services.save_provider(
            None,
            user=admin,
            data={
                "slug": "halcyon-entra",
                "name": "Halcyon Entra ID",
                "kind": IdentityProvider.Kind.OIDC,
                "enabled": False,
                "issuer": "https://login.halcyon-freight.example/v2.0",
                "client_id": "threatledger-demo",
                "client_secret_env": env_name,
                "allowed_domains": "halcyon-freight.example",
                "role_mapping": {"GRC-Risk": "risk_manager", "GRC-Audit": "auditor"},
            },
        )
        report.access += 1
