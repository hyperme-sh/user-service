"""Sync tenant-pack startup slug allowlists into the owner schema."""
from __future__ import annotations

import json
import os
from importlib.resources import files
from pathlib import Path

from sqlalchemy import text

_PATH_ENV = "USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH"
_BACKFILL_GUC = "app.startup_allowlist_backfill"


def _parse_paths(raw: str) -> tuple[Path, ...]:
    stripped = raw.strip()
    if not stripped:
        return ()
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings") from exc
        if not isinstance(items, list) or not all(isinstance(item, str) and item.strip() for item in items):
            raise ValueError(f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings")
        return tuple(Path(item.strip()).expanduser().resolve() for item in items)
    return (Path(stripped).expanduser().resolve(),)


def _slug_doc(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"{_PATH_ENV} file not found: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{_PATH_ENV} file is not valid JSON: {path}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{_PATH_ENV} file must be a JSON object: {path}")
    slugs = doc.get("slugs")
    if not isinstance(slugs, list) or not slugs or not all(isinstance(item, str) and item.strip() for item in slugs):
        raise ValueError(f"{_PATH_ENV} file requires a non-empty slugs string array: {path}")
    return [item.strip() for item in slugs]


def default_allowed_slugs_path() -> Path:
    return Path(str(files("user_service").joinpath("startup_allowed_slugs.default.json")))


def resolve_allowed_slugs_paths() -> tuple[Path, ...]:
    paths = _parse_paths(os.environ.get(_PATH_ENV, ""))
    if paths:
        return paths
    return (default_allowed_slugs_path(),)


def resolve_allowed_slugs_path() -> Path:
    return resolve_allowed_slugs_paths()[0]


def enable_backfill_rls_policy(connection) -> None:
    """Attach a temporary permissive SELECT policy gated by a migration-only GUC."""
    connection.execute(text("DROP POLICY IF EXISTS startup_allowlist_backfill ON startup_organizations"))
    connection.execute(
        text(
            "CREATE POLICY startup_allowlist_backfill ON startup_organizations "
            f"FOR SELECT USING (current_setting('{_BACKFILL_GUC}', true) = '1')"
        )
    )
    connection.execute(text("SELECT set_config(:guc, '1', true)"), {"guc": _BACKFILL_GUC})


def disable_backfill_rls_policy(connection) -> None:
    """Remove the temporary migration-only SELECT policy and reset the GUC."""
    connection.execute(text("DROP POLICY IF EXISTS startup_allowlist_backfill ON startup_organizations"))
    connection.execute(text("SELECT set_config(:guc, '', true)"), {"guc": _BACKFILL_GUC})


def grandfather_existing_startup_slugs(connection) -> None:
    """Idempotently backfill distinct existing startup org slugs under FORCE RLS."""
    enable_backfill_rls_policy(connection)
    try:
        connection.execute(
            text(
                "INSERT INTO startup_organization_slug_allowlist (slug) "
                "SELECT DISTINCT slug FROM startup_organizations "
                "ON CONFLICT DO NOTHING"
            )
        )
    finally:
        disable_backfill_rls_policy(connection)


def sync_allowed_slugs(connection) -> None:
    """Upsert pack/platform slugs; safe to run on every startup (idempotent)."""
    for path in resolve_allowed_slugs_paths():
        for slug in _slug_doc(path):
            connection.execute(
                text(
                    "INSERT INTO startup_organization_slug_allowlist (slug) "
                    "VALUES (:slug) ON CONFLICT DO NOTHING"
                ),
                {"slug": slug},
            )
