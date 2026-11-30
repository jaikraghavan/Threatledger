"""Read a secret from ``$NAME`` or the file named by ``$NAME_FILE`` (runtime lookups)."""

from __future__ import annotations

import os
import re
from pathlib import Path

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,99}$")
# Names an in-app admin may point at (OIDC client secrets). The prefix keeps deployment secrets
# such as DJANGO_SECRET_KEY or POSTGRES_PASSWORD out of reach: they would otherwise be sent to
# an admin-chosen token endpoint as the client secret.
OIDC_SECRET_RE = re.compile(r"^OIDC_[A-Z0-9_]{1,95}$")


def env_secret(name: str) -> str | None:
    if not NAME_RE.match(name or ""):
        return None
    value = os.environ.get(name)
    if value:
        return value
    path = os.environ.get(f"{name}_FILE")
    if path and Path(path).is_file():
        return Path(path).read_text(encoding="utf-8").strip()
    return None
