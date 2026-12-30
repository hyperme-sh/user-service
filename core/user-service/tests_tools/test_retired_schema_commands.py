"""Old provisioning scripts must fail before reading database credentials."""

import subprocess
import sys

import pytest


@pytest.mark.parametrize("module", ["api_key_schema", "authority_migrate", "startup_migrate"])
def test_schema_command_refuses_database_file(module, tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", f"user_service.{module}",
         "--database-url-file", str(tmp_path / "missing")],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 1
    assert result.stderr.strip().endswith("User schema commands are retired. Plane owns migrations.")
