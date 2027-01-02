"""Startup slug allowlist migration is forward-only and grandfathering-safe."""
from __future__ import annotations

import re
from importlib.resources import files

from sqlalchemy import text


def test_startup_slug_allowlist_sql_grandfathers_existing_slugs():
    sql = (files("user_service") / "startup_slug_allowlist.sql").read_text(encoding="utf-8")
    assert "SELECT DISTINCT slug FROM startup_organizations" in sql
    assert "DROP CONSTRAINT IF EXISTS startup_organizations_slug_check" in sql
    assert re.search(r"\bDELETE\s+FROM\b", sql, re.IGNORECASE) is None
    assert "startup_organization_slug_allowlist" in sql
    assert re.search(r"slug\s+IN\s*\(", sql, re.IGNORECASE) is None


def test_default_allowed_slugs_json_is_neutral():
    from user_service.startup_slug_allowlist import default_allowed_slugs_path, _slug_doc

    slugs = _slug_doc(default_allowed_slugs_path())
    assert slugs == ["example", "hyperme.sh"]

def test_allowed_slugs_supports_multiple_packs_and_names_env_on_error(monkeypatch, tmp_path):
    import json
    import pytest
    from user_service.startup_slug_allowlist import _slug_doc, resolve_allowed_slugs_paths

    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(json.dumps({"slugs": ["tenant-a"]}), encoding="utf-8")
    b.write_text(json.dumps({"slugs": ["tenant-b"]}), encoding="utf-8")
    monkeypatch.setenv("USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH", json.dumps([str(a), str(b)]))
    paths = resolve_allowed_slugs_paths()
    assert len(paths) == 2
    assert _slug_doc(paths[0]) == ["tenant-a"]
    assert _slug_doc(paths[1]) == ["tenant-b"]

    with pytest.raises(FileNotFoundError, match="USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH"):
        _slug_doc(tmp_path / "missing.json")
    monkeypatch.setenv("USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH", "[not-json")
    with pytest.raises(ValueError, match="USER_SERVICE_STARTUP_ALLOWED_SLUGS_PATH"):
        resolve_allowed_slugs_paths()
