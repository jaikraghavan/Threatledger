from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError

from threatledger.frameworks import libraries, services


class Command(BaseCommand):
    help = (
        "Load bundled framework libraries (data/libraries, from CISO Assistant Community). "
        "Frameworks load before mapping sets. Use --list to see what is bundled."
    )

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("files", nargs="*", help="Library file names (default: all)")
        parser.add_argument("--list", action="store_true", help="List bundled libraries")

    def handle(self, *args: Any, **opts: Any) -> None:
        entries = libraries.manifest()
        if opts["list"]:
            state = libraries.loaded_state(entries)
            for e in entries:
                mark = "loaded" if state[e.file] else "-"
                self.stdout.write(f"{mark:7} {e.kind:9} {e.file}  ({e.licence_basis})")
            return
        wanted = opts["files"] or [e.file for e in entries]
        unknown = set(wanted) - {e.file for e in entries}
        if unknown:
            raise CommandError(f"Not bundled: {', '.join(sorted(unknown))}")
        ordered = sorted(
            (e for e in entries if e.file in wanted), key=lambda e: e.kind != "framework"
        )
        for e in ordered:
            try:
                r = services.load_bundled_library(e.file)
            except libraries.LibraryError as exc:
                raise CommandError(f"{e.file}: {exc}") from exc
            if r.kind == "framework":
                self.stdout.write(f"{e.file}: +{r.created} requirements, {r.updated} updated")
            else:
                note = f", skipped sets: {'; '.join(r.sets_skipped)}" if r.sets_skipped else ""
                self.stdout.write(
                    f"{e.file}: +{r.mappings_created} mappings, "
                    f"{r.mappings_unresolved} unresolved{note}"
                )
        self.stdout.write(self.style.SUCCESS("Libraries loaded."))
