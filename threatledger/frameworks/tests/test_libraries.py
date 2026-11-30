from __future__ import annotations

import hashlib

import pytest
import yaml
from django.core.management import call_command
from django.urls import reverse

from threatledger.accounts.roles import Role
from threatledger.audit.models import Action, AuditEvent
from threatledger.frameworks import inference, libraries, services
from threatledger.frameworks.compliance import ReqStatus
from threatledger.frameworks.models import Framework, MappingSet, Requirement, RequirementMapping
from threatledger.risks.tests.helpers import make_control

pytestmark = pytest.mark.django_db

FW_A = {
    "urn": "urn:intuitem:risk:library:test-a",
    "ref_id": "Test-A 1.0",
    "name": "Test A",
    "copyright": "Public domain test text",
    "provider": "Test body",
    "packager": "intuitem",
    "version": 2,
    "objects": {
        "framework": {
            "urn": "urn:intuitem:risk:framework:test-a",
            "ref_id": "TEST-A",
            "name": "Test framework A",
            "implementation_groups_definition": [{"ref_id": "L1"}, {"ref_id": "L2"}],
            "requirement_nodes": [
                {
                    "urn": "urn:intuitem:risk:req_node:test-a:d",
                    "assessable": False,
                    "ref_id": "D",
                    "name": "Domain",
                },
                {
                    "urn": "urn:intuitem:risk:req_node:test-a:1",
                    "assessable": True,
                    "ref_id": "A-1",
                    "description": "Do the first thing",
                    "parent_urn": "urn:intuitem:risk:req_node:test-a:d",
                    "annotation": "Look at logs",
                    "implementation_groups": ["L1", "L2"],
                },
                {
                    "urn": "urn:intuitem:risk:req_node:test-a:recital-9",
                    "assessable": True,
                    "description": "Unnamed node",
                    "parent_urn": "urn:intuitem:risk:req_node:test-a:d",
                },
            ],
        }
    },
}


def _mapping(target_ref: str = "a.5.15", rel: str = "equal") -> dict:
    return {
        "urn": "urn:intuitem:risk:library:map-test",
        "name": "Test A <-> ISO",
        "copyright": "CC BY 4.0 test",
        "provider": "Test body",
        "objects": {
            "requirement_mapping_sets": [
                {
                    "urn": "urn:intuitem:risk:req_mapping_set:a-iso",
                    "name": "A -> ISO",
                    "source_framework_urn": "urn:intuitem:risk:framework:test-a",
                    "target_framework_urn": "urn:intuitem:risk:framework:iso27001-2022",
                    "requirement_mappings": [
                        {
                            "source_requirement_urn": "urn:intuitem:risk:req_node:test-a:1",
                            "target_requirement_urn": f"urn:intuitem:risk:req_node:iso27001-2022:{target_ref}",
                            "relationship": rel,
                            "strength_of_relationship": 8,
                            "rationale": "Same idea",
                        },
                        {
                            "source_requirement_urn": "urn:intuitem:risk:req_node:test-a:1",
                            "target_requirement_urn": "urn:intuitem:risk:req_node:iso27001-2022:5.2",
                            "relationship": "intersect",
                        },
                    ],
                },
                {  # the reverse set, as CISO Assistant ships them: skipped as a duplicate
                    "urn": "urn:intuitem:risk:req_mapping_set:iso-a",
                    "name": "ISO -> A",
                    "source_framework_urn": "urn:intuitem:risk:framework:iso27001-2022",
                    "target_framework_urn": "urn:intuitem:risk:framework:test-a",
                    "requirement_mappings": [],
                },
            ]
        },
    }


def _bytes(doc: dict) -> bytes:
    return yaml.safe_dump(doc).encode()


@pytest.fixture
def iso(org):
    services.seed_frameworks(org)
    return Framework.objects.get(code="ISO27001-2022")


# ----------------------------------------------------------------------------- importer
def test_framework_library_import_keeps_provenance_and_is_idempotent(org):
    r = libraries.import_library(_bytes(FW_A))
    fw = r.framework
    assert fw is not None
    assert (r.created, fw.code, fw.urn) == (3, "TEST-A", "urn:intuitem:risk:framework:test-a")
    assert (fw.provider, fw.copyright, fw.packager, fw.library_version) == (
        "Test body",
        "Public domain test text",
        "intuitem",
        2,
    )
    assert fw.baselines == ["L1", "L2"]
    a1 = Requirement.objects.get(framework=fw, ref="A-1")
    assert a1.parent is not None
    assert a1.parent.ref == "D" and not a1.is_domain and a1.baselines == ["L1", "L2"]
    assert "Guidance: Look at logs" in a1.text
    assert Requirement.objects.filter(framework=fw, ref="recital-9").exists()  # ref from URN
    again = libraries.import_library(_bytes(FW_A))
    assert (again.created, again.updated) == (0, 3)
    assert fw not in services.adopted_frameworks(org)  # admins opt in deliberately


def test_code_clash_and_bad_files():
    Framework.objects.create(code="TEST-A", name="Mine")
    with pytest.raises(libraries.LibraryError, match="code TEST-A"):
        libraries.import_library(_bytes(FW_A))
    with pytest.raises(libraries.LibraryError):
        libraries.import_library(b"just: text")
    with pytest.raises(libraries.LibraryError):
        libraries.import_library(b"{{{")
    assert libraries.is_library(_bytes(FW_A)) and not libraries.is_library(b"framework: {code: X}")


def test_mapping_import_resolves_aliases_and_skips_reverse_sets(iso):
    libraries.import_library(_bytes(FW_A))
    r = libraries.import_library(_bytes(_mapping()))
    assert r.mappings_created == 1 and r.mappings_unresolved == 1  # clause 5.2 is not seeded
    m = RequirementMapping.objects.get(mapping_set__urn="urn:intuitem:risk:req_mapping_set:a-iso")
    assert (m.to_requirement.ref, m.relationship, m.strength, m.rationale) == (
        "A.5.15",
        "equal",
        8,
        "Same idea",
    )
    assert MappingSet.objects.count() == 1
    assert MappingSet.objects.get().copyright == "CC BY 4.0 test"


def test_mapping_before_framework_is_reported(iso):
    r = libraries.import_library(_bytes(_mapping()))
    assert (
        r.mappings_created == 0
        and "load urn:intuitem:risk:framework:test-a first" in r.sets_skipped[0]
    )


# ----------------------------------------------------------------------------- inference
def test_inference_rules():
    c = inference.contribution
    assert c("equal", ReqStatus.MET) == ReqStatus.MET
    assert c("superset", ReqStatus.PARTIAL) == ReqStatus.PARTIAL
    assert c("subset", ReqStatus.MET) == ReqStatus.PARTIAL
    assert c("intersect", ReqStatus.MET) == ReqStatus.PARTIAL
    assert c("equal", ReqStatus.GAP) == ReqStatus.GAP
    assert c("equal", ReqStatus.NO_CONTROL) is None and c("not_related", ReqStatus.MET) is None
    assert inference.best([None, ReqStatus.GAP, ReqStatus.PARTIAL]) == ReqStatus.PARTIAL
    assert inference.best([None]) is None
    assert inference.REVERSE["subset"] == "superset"


def test_compliance_inferred_both_directions(org, users, iso):
    libraries.import_library(_bytes(FW_A))
    libraries.import_library(_bytes(_mapping(rel="subset")))  # A-1 ⊂ A.5.15
    a = Framework.objects.get(code="TEST-A")
    ctl = make_control(org, "CTL-X", status="implemented")
    rm = users[Role.RISK_MANAGER]
    iso_req = Requirement.objects.get(framework=iso, ref="A.5.15")
    services.map_control(iso_req, ctl, user=rm)
    # Reading A-1 from the ISO side: ISO A.5.15 is a superset of A-1 → met carries over.
    result = services.framework_result(a, org)
    a1 = Requirement.objects.get(framework=a, ref="A-1")
    assert result.summary.by_requirement[a1.pk] == ReqStatus.NO_CONTROL
    assert result.inferred[a1.pk] == ReqStatus.MET
    assert result.with_mappings.met == 1 and result.summary.met == 0
    # Other direction: A-1 met (a subset of A.5.15) gives ISO only partial.
    services.unmap_control(iso_req.control_links.get(), user=rm)
    services.map_control(a1, ctl, user=rm)
    iso_result = services.framework_result(iso, org)
    assert iso_result.inferred[iso_req.pk] == ReqStatus.PARTIAL
    # Own controls always win over inference.
    services.map_control(iso_req, make_control(org, "CTL-Y", status="not_implemented"), user=rm)
    assert iso_req.pk not in services.framework_result(iso, org).inferred


# ----------------------------------------------------------------------------- bundle integrity
def test_bundle_matches_manifest_and_licences():
    entries = libraries.manifest()
    assert len(entries) >= 15
    files = {p.name for p in libraries.LIBRARY_DIR.glob("*.yaml")} - {"MANIFEST.yaml"}
    assert files == {e.file for e in entries}, "every bundled file must be in the manifest"
    allowed = (
        "public",
        "European Union law",
        "CC BY 4.0",
        "Open Government Licence",
        "AGPL-3.0",
        "NIST",
    )
    for e in entries:
        body = (libraries.LIBRARY_DIR / e.file).read_bytes()
        assert hashlib.sha256(body).hexdigest() == e.sha256, e.file
        doc = yaml.safe_load(body)
        assert str(doc.get("copyright", "")).strip() == e.copyright, f"{e.file}: copyright changed"
        assert any(a in e.licence_basis for a in allowed), f"{e.file}: no redistribution basis"
        assert "ISO/IEC" not in str(doc.get("provider", "")), f"{e.file}: ISO content not allowed"


def test_notice_lists_every_bundled_library():
    from pathlib import Path

    from django.conf import settings

    notice = (Path(settings.BASE_DIR) / "NOTICE").read_text()
    for e in libraries.manifest():
        assert e.file in notice, f"{e.file} missing from NOTICE"


def test_load_real_bundled_libraries_and_command(org, iso, capsys):
    call_command(
        "load_libraries",
        "nis2-directive.yaml",
        "cmmc-2.0.yaml",
        "nist-csf-2.0.yaml",
        "mapping-cmmc-2.0-and-nist-csf-2.0.yaml",
    )
    out = capsys.readouterr().out
    assert "nis2-directive.yaml: +17 requirements" in out and "+190 mappings" in out
    nis2 = Framework.objects.get(code="NIS2-DIRECTIVE")
    assert nis2.copyright and nis2.provider == "EU"
    call_command("load_libraries", "--list")
    assert "loaded" in capsys.readouterr().out
    assert AuditEvent.objects.filter(action=Action.IMPORT).count() >= 4
    with pytest.raises(Exception, match="Not bundled"):
        call_command("load_libraries", "nope.yaml")


# ----------------------------------------------------------------------------- views
def test_library_page_upload_and_requirement_evidence(client_for, org, users, iso):
    from django.core.files.uploadedfile import SimpleUploadedFile

    admin = client_for(Role.ADMIN)
    page = admin.get(reverse("frameworks:library"))
    assert page.status_code == 200 and b"NIST CSF version 2.0" in page.content
    assert b"Load" in page.content
    r = admin.post(reverse("frameworks:library_load"), {"file": "nis2-directive.yaml"}, follow=True)
    assert b"requirements added" in r.content
    up = admin.post(
        reverse("frameworks:import"), {"file": SimpleUploadedFile("a.yaml", _bytes(FW_A))}
    )
    assert up.status_code == 302 and up["Location"].endswith("/frameworks/TEST-A/")
    admin.post(
        reverse("frameworks:import"), {"file": SimpleUploadedFile("m.yaml", _bytes(_mapping()))}
    )
    ctl = make_control(org, "CTL-Z", status="implemented")
    services.map_control(
        Requirement.objects.get(framework=iso, ref="A.5.15"), ctl, user=users[Role.RISK_MANAGER]
    )
    a1 = Requirement.objects.get(framework__code="TEST-A", ref="A-1")
    detail = client_for(Role.VIEWER).get(reverse("frameworks:requirement", args=["TEST-A", a1.pk]))
    assert b"Evidence from mapped frameworks" in detail.content and b"A.5.15" in detail.content
    fw_page = client_for(Role.VIEWER).get(reverse("frameworks:detail", args=["TEST-A"]))
    assert b"with mappings" in fw_page.content and b"Public domain test text" in fw_page.content
    assert (
        client_for(Role.VIEWER).post(reverse("frameworks:library_load"), {"file": "x"}).status_code
        == 403
    )
