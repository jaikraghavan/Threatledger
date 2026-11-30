"""Import CISO Assistant library files (framework and requirement-mapping-set YAML).

Format: https://github.com/intuitem/ciso-assistant-community (backend/library). Each file keeps its
own ``copyright``, ``provider`` and ``packager``; we store them on the Framework / MappingSet and
show them wherever the content appears. Translations and unrelated objects are ignored.

Imports are idempotent: frameworks and requirements are matched by URN, mappings by requirement
pair. Requirements are never deleted. Mapping URNs that point at our own seeded frameworks (NIST
SP 800-53, ISO/IEC 27001 Annex A) resolve through ``ALIASES`` by reference.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings
from django.db import transaction

from threatledger.controls.models import MappingSource

from .models import (
    ContentLevel,
    Framework,
    MappingSet,
    OrgFramework,
    Requirement,
    RequirementMapping,
)

LIBRARY_DIR = Path(settings.BASE_DIR) / "data" / "libraries"
MAX_BYTES = 12 * 1024 * 1024
FW_PREFIX = "urn:intuitem:risk:framework:"
NODE_PREFIX = "urn:intuitem:risk:req_node:"
# CISO Assistant framework URN -> our seeded framework code (requirements resolved by ref).
ALIASES = {
    "nist-sp-800-53-rev5": "NIST-800-53-R5",
    "iso27001-2022": "ISO27001-2022",
}
# Readable codes (used in URLs) for libraries whose upstream ref_id is long or unclear.
SHORT_CODES = {
    "annex-technical-and-methodological-requirements-nis2": "NIS2-IR-2024-2690",
    "cra-resolution-annexes": "EU-CRA",
    "ai-act": "EU-AI-ACT",
}
RELATIONSHIPS = {"equal", "subset", "superset", "intersect", "not_related"}


class LibraryError(ValueError):
    """The file is not a usable library (shown to the user)."""


@dataclass
class LibraryResult:
    kind: str
    name: str
    framework: Framework | None = None
    created: int = 0
    updated: int = 0
    mappings_created: int = 0
    mappings_unresolved: int = 0
    sets_skipped: list[str] = field(default_factory=list)


def read(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_BYTES:
        raise LibraryError("Library file is too large.")
    try:
        doc = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise LibraryError(f"Not valid YAML: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("objects"), dict):
        raise LibraryError("Not a CISO Assistant library (no 'objects').")
    return doc


def is_library(data: bytes) -> bool:
    head = data[:4000].decode("utf-8", "ignore")
    return "urn:intuitem:" in head and "objects:" in data.decode("utf-8", "ignore")


def _code(ref_id: str) -> str:
    code = re.sub(r"[^A-Za-z0-9_-]+", "-", ref_id).strip("-").upper()[:40]
    if len(code) < 2:
        raise LibraryError("Library has no usable ref_id.")
    return code


def _node_ref(node: dict[str, Any], fw_slug: str) -> str:
    ref = node.get("ref_id")
    if not ref:
        urn = str(node["urn"])
        ref = urn.split(f"{fw_slug}:", 1)[-1] if f"{fw_slug}:" in urn else urn.rsplit(":", 1)[-1]
    return str(ref).strip()[:64]


def _provenance(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "provider": str(doc.get("provider") or "")[:200],
        "copyright": str(doc.get("copyright") or "").strip(),
        "packager": str(doc.get("packager") or "")[:100],
        "library_version": doc.get("version") if isinstance(doc.get("version"), int) else None,
    }


# ----------------------------------------------------------------------------- frameworks
@transaction.atomic
def import_framework(doc: dict[str, Any]) -> LibraryResult:
    fw_data = doc["objects"].get("framework")
    if not isinstance(fw_data, dict) or "urn" not in fw_data:
        raise LibraryError("The library has no framework.")
    urn = str(fw_data["urn"])
    slug = urn.removeprefix(FW_PREFIX)
    groups = [str(g.get("ref_id")) for g in fw_data.get("implementation_groups_definition") or []]
    defaults = {
        "name": str(fw_data.get("name") or doc.get("name"))[:200],
        "description": str(fw_data.get("description") or doc.get("description") or ""),
        "publisher": str(doc.get("provider") or "")[:200],
        "content_level": ContentLevel.FULL,
        "baselines": groups,
        "library_ref": str(doc.get("urn") or "")[:200],
        "is_indicative": True,
        "licence_note": f"Packaged by {doc.get('packager') or 'unknown'} from "
        f"{doc.get('provider') or 'the publisher'}; see the copyright notice.",
        **_provenance(doc),
    }
    framework = Framework.objects.filter(urn=urn).first()
    if framework is None:
        code = SHORT_CODES.get(slug) or _code(
            str(fw_data.get("ref_id") or doc.get("ref_id") or slug)
        )
        clash = Framework.objects.filter(code=code).first()
        if clash is not None:
            raise LibraryError(f"A different framework already uses the code {code}.")
        framework = Framework.objects.create(code=code, urn=urn, **defaults)
        # Library frameworks start "not adopted": an admin opts in from the Compliance page.
        from threatledger.org.models import Organisation

        OrgFramework.objects.bulk_create(
            OrgFramework(organisation=org, framework=framework, adopted=False)
            for org in Organisation.objects.all()
        )
    else:
        for key, value in defaults.items():
            setattr(framework, key, value)
        framework.save()
    existing = {r.urn: r for r in framework.requirements.all() if r.urn}
    result = LibraryResult("framework", framework.name, framework)
    used_refs = {r.ref for r in framework.requirements.all()}
    by_urn: dict[str, Requirement] = {}
    parents: list[tuple[Requirement, str]] = []
    for order, node in enumerate(fw_data.get("requirement_nodes") or [], start=1):
        node_urn = str(node["urn"])
        req = existing.get(node_urn)
        description = str(node.get("description") or "")
        annotation = str(node.get("annotation") or "")
        name = str(node.get("name") or "")
        ref = _node_ref(node, slug)
        title = (name or description or ref)[:500]
        text = description if name else ""
        if annotation:
            text = f"{text}\n\nGuidance: {annotation}".strip()
        values = {
            "title": title,
            "text": text,
            "order": order,
            "is_domain": not bool(node.get("assessable")),
            "baselines": [str(g) for g in node.get("implementation_groups") or []],
        }
        if req is None:
            unique_ref, n = ref, 2
            while unique_ref in used_refs:
                unique_ref, n = f"{ref[:58]}~{n}", n + 1
            used_refs.add(unique_ref)
            req = Requirement.objects.create(
                framework=framework, urn=node_urn, ref=unique_ref, **values
            )
            result.created += 1
        else:
            for key, value in values.items():
                setattr(req, key, value)
            req.save()
            result.updated += 1
        by_urn[node_urn] = req
        if node.get("parent_urn"):
            parents.append((req, str(node["parent_urn"])))
    for req, parent_urn in parents:
        parent = by_urn.get(parent_urn)
        if parent is not None and req.parent_id != parent.pk:
            req.parent = parent
            req.save(update_fields=["parent"])
    return result


# ----------------------------------------------------------------------------- mappings
def _resolver() -> Any:
    alias_fw = {slug: Framework.objects.filter(code=code).first() for slug, code in ALIASES.items()}
    alias_refs: dict[str, dict[str, Requirement]] = {}
    urn_cache: dict[str, Requirement | None] = {}

    def framework(urn: str) -> Framework | None:
        fw = Framework.objects.filter(urn=urn).first()
        return fw or alias_fw.get(urn.removeprefix(FW_PREFIX))

    def requirement(urn: str) -> Requirement | None:
        if urn in urn_cache:
            return urn_cache[urn]
        req = Requirement.objects.filter(urn=urn).first()
        if req is None and urn.startswith(NODE_PREFIX):
            slug, _, ref = urn.removeprefix(NODE_PREFIX).partition(":")
            fw = alias_fw.get(slug)
            if fw is not None:
                if slug not in alias_refs:
                    alias_refs[slug] = {r.ref.lower(): r for r in fw.requirements.all()}
                req = alias_refs[slug].get(ref.lower())
        urn_cache[urn] = req
        return req

    return framework, requirement


@transaction.atomic
def import_mappings(doc: dict[str, Any]) -> LibraryResult:
    sets = doc["objects"].get("requirement_mapping_sets") or []
    if isinstance(doc["objects"].get("requirement_mapping_set"), dict):
        sets = [doc["objects"]["requirement_mapping_set"], *sets]
    if not sets:
        raise LibraryError("The library has no requirement mapping set.")
    find_framework, find_requirement = _resolver()
    result = LibraryResult("mapping", str(doc.get("name") or "mapping"))
    seen_pairs: set[tuple[int, int]] = set()
    for s in sets:
        source = find_framework(str(s["source_framework_urn"]))
        target = find_framework(str(s["target_framework_urn"]))
        if source is None or target is None:
            missing = s["source_framework_urn"] if source is None else s["target_framework_urn"]
            result.sets_skipped.append(f"{s.get('name', s['urn'])}: load {missing} first")
            continue
        if (target.pk, source.pk) in seen_pairs:
            continue  # the reverse set of one already imported from this file
        seen_pairs.add((source.pk, target.pk))
        mapping_set, _ = MappingSet.objects.update_or_create(
            urn=str(s["urn"]),
            defaults={
                "name": str(s.get("name") or doc.get("name"))[:300],
                "description": str(s.get("description") or ""),
                "source_framework": source,
                "target_framework": target,
                **_provenance(doc),
            },
        )
        for m in s.get("requirement_mappings") or []:
            rel = str(m.get("relationship") or "intersect")
            if rel not in RELATIONSHIPS:
                result.mappings_unresolved += 1
                continue
            a = find_requirement(str(m["source_requirement_urn"]))
            b = find_requirement(str(m["target_requirement_urn"]))
            if a is None or b is None or a.pk == b.pk:
                result.mappings_unresolved += 1
                continue
            strength = m.get("strength_of_relationship")
            _, created = RequirementMapping.objects.update_or_create(
                from_requirement=a,
                to_requirement=b,
                defaults={
                    "relationship": rel,
                    "source": MappingSource.IMPORT,
                    "indicative": True,
                    "mapping_set": mapping_set,
                    "strength": strength if isinstance(strength, int) else None,
                    "rationale": str(m.get("rationale") or "")[:500],
                },
            )
            result.mappings_created += int(created)
    return result


def import_library(data: bytes) -> LibraryResult:
    doc = read(data)
    if "framework" in doc["objects"]:
        return import_framework(doc)
    return import_mappings(doc)


# ----------------------------------------------------------------------------- bundle
@dataclass
class BundledLibrary:
    file: str
    name: str
    kind: str
    provider: str
    copyright: str
    licence_basis: str
    sha256: str
    urn: str
    framework_urn: str = ""
    mapping_set_urns: tuple[str, ...] = ()


def manifest() -> list[BundledLibrary]:
    path = LIBRARY_DIR / "MANIFEST.yaml"
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [
        BundledLibrary(
            file=e["file"],
            name=str(e.get("name") or e["file"]),
            kind=e["kind"],
            provider=str(e.get("provider") or ""),
            copyright=str(e.get("copyright") or ""),
            licence_basis=str(e.get("licence_basis") or ""),
            sha256=e["sha256"],
            urn=str(e.get("urn") or ""),
            framework_urn=str(e.get("framework_urn") or ""),
            mapping_set_urns=tuple(e.get("mapping_set_urns") or ()),
        )
        for e in data.get("libraries", [])
    ]


def load_bundled(name: str) -> LibraryResult:
    """Load one bundled library after verifying it against the manifest checksum."""
    entry = next((e for e in manifest() if e.file == name), None)
    if entry is None:
        raise LibraryError("Unknown bundled library.")
    body = (LIBRARY_DIR / entry.file).read_bytes()
    if hashlib.sha256(body).hexdigest() != entry.sha256:
        raise LibraryError(f"{entry.file} does not match its manifest checksum.")
    return import_library(body)


def loaded_state(entries: list[BundledLibrary]) -> dict[str, bool]:
    """file -> already imported? (two queries, no file parsing)."""
    fw = set(Framework.objects.exclude(urn=None).values_list("urn", flat=True))
    sets = set(MappingSet.objects.values_list("urn", flat=True))
    return {
        e.file: (e.framework_urn in fw)
        if e.kind == "framework"
        else bool(sets & set(e.mapping_set_urns))
        for e in entries
    }
