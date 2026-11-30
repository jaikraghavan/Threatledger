"""Refresh the bundled framework libraries from CISO Assistant Community (maintainer tool).

    uv run python scripts/fetch_libraries.py [--commit <sha>]

Downloads the curated files below at a pinned commit into data/libraries/ and rewrites
data/libraries/MANIFEST.yaml with each file's SHA-256, provider and copyright notice. Only files
whose own copyright notice permits redistribution are listed (public law, US Government works,
CC BY 4.0, UK OGL, or AGPL-licensed community/intuitem mappings). Review the diff before
committing: the test suite checks every file against the manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "libraries"
UPSTREAM = "https://raw.githubusercontent.com/intuitem/ciso-assistant-community"
PATH = "backend/library/libraries"
DEFAULT_COMMIT = "fc607867f3a6de1710c52342919721e57ec01074"

# file -> licence basis (why it may be redistributed under ThreatLedger's AGPL-3.0)
CURATED = {
    "nist-csf-2.0.yaml": "US Government work (NIST), public",
    "nist-ai-rmf-1.0.yaml": "US Government work (NIST), public",
    "nist-privacy-1.0.yaml": "US Government work (NIST), public",
    "nist-ssdf-1.1.yaml": "US Government work (NIST), public",
    "gdpr.yaml": "European Union law",
    "nis2-directive.yaml": "European Union law",
    "annex-nis2-regulation--2024-2690-with-technical-implementation-guidance-by-enisa.yaml": (
        "European Union law; ENISA guidance"
    ),
    "dora.yaml": "European Union law",
    "ai-act.yaml": "European Union law",
    "cra-regulation-annexes.yaml": "European Union law",
    "essential-eight-2023.yaml": "CC BY 4.0, Commonwealth of Australia (ASD)",
    "ncsc-caf-4.0.yaml": "UK Open Government Licence v3.0 (NCSC)",
    "cmmc-2.0.yaml": "CC BY 4.0 (CMU / JHU APL, DoD-funded, approved for public release)",
    "mapping-annex-technical-and-methodological-requirements-nis2-and-nist-csf-2.0.yaml": (
        "CC BY 4.0 (ENISA)"
    ),
    "mapping-annex-technical-and-methodological-requirements-nis2-and-iso27001-2022.yaml": (
        "CC BY 4.0 (ENISA); ISO referenced by identifier only"
    ),
    "mapping-nist-sp-800-53-rev5-to-iso27001-2022.yaml": "US Government work (NIST OLIR)",
    "mapping-nist-csf-2.0-to-iso27001-2022.yaml": "US Government work (NIST OLIR)",
    "mapping-cmmc-2.0-and-nist-csf-2.0.yaml": "AGPL-3.0 (intuitem, CISO Assistant Community)",
    "mapping-cra-regulation-annexes-and-iso27001-2022.yaml": (
        "AGPL-3.0 community mapping; ISO referenced by identifier only"
    ),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--commit", default=DEFAULT_COMMIT)
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, basis in CURATED.items():
        url = f"{UPSTREAM}/{args.commit}/{PATH}/{name}"
        with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 - fixed https URL
            body = resp.read()
        doc = yaml.safe_load(body)
        if not isinstance(doc, dict) or "objects" not in doc:
            print(f"not a library: {name}", file=sys.stderr)
            return 1
        (OUT / name).write_bytes(body)
        objs = doc["objects"]
        entries.append(
            {
                "file": name,
                "sha256": hashlib.sha256(body).hexdigest(),
                "urn": doc.get("urn"),
                "name": doc.get("name"),
                "provider": doc.get("provider"),
                "packager": doc.get("packager"),
                "version": doc.get("version"),
                "copyright": str(doc.get("copyright", "")).strip(),
                "licence_basis": basis,
                "kind": "mapping" if "requirement_mapping_sets" in objs else "framework",
                "framework_urn": (objs.get("framework") or {}).get("urn"),
                "mapping_set_urns": [s["urn"] for s in objs.get("requirement_mapping_sets") or []],
            }
        )
        print(f"{name}: {len(body):,} bytes")
    manifest = {
        "schema": "threatledger-library-manifest/1",
        "upstream": "https://github.com/intuitem/ciso-assistant-community",
        "commit": args.commit,
        "notice": "Packaged by intuitem (CISO Assistant Community, AGPL-3.0). Each file keeps its "
        "own copyright and provider fields; see NOTICE.",
        "libraries": entries,
    }
    (OUT / "MANIFEST.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
