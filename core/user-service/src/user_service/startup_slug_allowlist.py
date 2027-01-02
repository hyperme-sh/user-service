"""Sync tenant-pack startup slug allowlists into the owner schema."""
from __future__ import annotations

import json
import os
from importlib.resources import files
from pathlib import Path

from sqlalchemy import text

_PATH_ENV = "USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH"


def _slug_doc(path: Path) -> list[str]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("startup allowed slugs file must be a JSON object")
    slugs = doc.get("slugs")
    if not isinstance(slugs, list) or not all(isinstance(item, str) and item.strip() for item in slugs):
        raise ValueError("startup allowed slugs file requires a slugs string array")
    return [item.strip() for item in slugs]


def default_allowed_slugs_path() -> Path:
    return Path(str(files("user_service").joinpath("startup_allowed_slugs.default.json")))


def resolve_allowed_slugs_path() -> Path:
    raw = os.environ.get(_PATH_ENV, "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return default_allowed_slugs_path()


_BACKFILL_GUC = "app.startup_allowlist_backfill"


def grandfather_existing_startup_slugs(connection) -> None:
    """Grandfather every distinct org slug before attaching the allowlist foreign key.

    startup_organizations is under FORCE ROW LEVEL SECURITY, so a plain INSERT…SELECT
    inside the SQL revision cannot see rows without tenant context. A temporary
    permissive SELECT policy gated by a migration-only GUC is OR-ed with the tenant
    policy for the duration of this backfill.
    """
  # DDL policy expressions cannot use server-side bind parameters (psycopg3).
    connection.execute(
        text(
            "CREATE POLICY startup_allowlist_backfill ON startup_organizations "
            f"FOR SELECT USING (current_setting('{_BACKFILL_GUC}', true) = '1')"
        ),
    )
    try:
        connection.execute(
            text("SELECT set_config(:guc, '1', true)"),
            {"guc": _BACKFILL_GUC},
        )
        connection.execute(
            text(
                "INSERT INTO startup_organization_slug_allowlist (slug) "
                "SELECT DISTINCT slug FROM startup_organizations "
                "ON CONFLICT DO NOTHING"
            )
        )
    finally:
        connection.execute(text("DROP POLICY IF EXISTS startup_allowlist_backfill ON startup_organizations"))
        connection.execute(text("SELECT set_config(:guc, '', true)"), {"guc": _BACKFILL_GUC})


def sync_allowed_slugs(connection) -> None:
    """Upsert pack/platform slugs; safe to run on every startup (idempotent)."""
    for slug in _slug_doc(resolve_allowed_slugs_path()):
        connection.execute(
            text(
                "INSERT INTO startup_organization_slug_allowlist (slug) "
                "VALUES (:slug) ON CONFLICT DO NOTHING"
            ),
            {"slug": slug},
        )