"""Startup slug allowlist migration is forward-only and grandfathering-safe."""
from __future__ import annotations

import re
from importlib.resources import files


def test_startup_slug_allowlist_sql_grandfathers_existing_slugs():
    import inspect

    from user_service import startup_migrate
    from user_service.startup_slug_allowlist import grandfather_existing_startup_slugs

    sql = (files("user_service") / "startup_slug_allowlist.sql").read_text(encoding="utf-8")
    assert "0006_startup_slug_rls_backfill" in inspect.getsource(startup_migrate.install)
    assert "SELECT DISTINCT slug FROM startup_organizations" in sql
    assert "SELECT DISTINCT slug FROM startup_organizations" in inspect.getsource(
        grandfather_existing_startup_slugs
    )
    assert "DROP CONSTRAINT IF EXISTS startup_organizations_slug_check" in sql
    assert re.search(r"\bDELETE\s+FROM\b", sql, re.IGNORECASE) is None
    assert "startup_organization_slug_allowlist" in sql
    assert re.search(r"slug\s+IN\s*\(", sql, re.IGNORECASE) is None


def test_default_allowed_slugs_json_is_neutral():
    from user_service.startup_slug_allowlist import default_allowed_slugs_path, _slug_doc

    slugs = _slug_doc(default_allowed_slugs_path())
    assert slugs == ["example", "hyperme.sh"]