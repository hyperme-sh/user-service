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


def test_wallet_installer_is_absent():
    from importlib.util import find_spec

    assert find_spec("user_service.wallet_command_schema") is None


def test_historical_policy_repair_is_absent():
    from importlib.util import find_spec

    assert find_spec("user_service.reconcile_identity_rls") is None


def test_tenant_adoption_is_absent():
    from importlib.util import find_spec
    from user_service import fixture_topology

    assert find_spec("user_service.adopt_test_tenant") is None
    assert not hasattr(fixture_topology, "transition")


@pytest.mark.parametrize("action", ["apply", "rollback"])
def test_topology_rejects_writes_before_opening_files(action, tmp_path):
    missing = str(tmp_path / "missing")
    result = subprocess.run(
        [sys.executable, "-m", "user_service.fixture_topology", action,
         "--previous", missing, "--desired", missing, "--database-url-file", missing],
        capture_output=True, text=True, check=False, timeout=30,
    )
    assert result.returncode == 2
    assert "invalid choice" in result.stderr and action in result.stderr


def test_offline_topology_plan(tmp_path):
    import json
    from user_service.fixture_topology import ADDITION, plan

    previous = tmp_path / "previous.json"
    desired = tmp_path / "desired.json"
    manifest = dict(schema_version=1, environment="test", generation="test-reset-v1",
                    tenants=[dict(key="active", id="a"), dict(key="isolation", id="b")])
    previous.write_text(json.dumps(manifest))
    manifest["tenants"].append(ADDITION)
    desired.write_text(json.dumps(manifest))
    result = subprocess.run(
        [sys.executable, "-m", "user_service.fixture_topology", "plan",
         "--previous", str(previous), "--desired", str(desired)],
        capture_output=True, text=True, check=True, timeout=30,
    )
    assert json.loads(result.stdout) == plan(previous.read_bytes(), desired.read_bytes())


@pytest.mark.parametrize("module", [
    "first_login_fixture",
    "flags_run_member",
    "s3rch_forum_host_fixture",
    "s3rch_forum_renter_fixture",
    "second_host_fixture",
    "visor_desktop_fixture",
])
def test_retired_fixture_commands_are_absent(module):
    from importlib.util import find_spec

    assert find_spec(f"user_service.{module}") is None


@pytest.mark.parametrize("module", ["startup_github_fixture", "registration_ban_fixture"])
def test_legacy_fixture_writers_are_retired(module, tmp_path):
    from importlib import import_module

    assert not hasattr(import_module(f"user_service.{module}"), "provision")
    result = subprocess.run(
        [sys.executable, "-m", f"user_service.{module}", "--input", str(tmp_path / "missing")],
        capture_output=True, text=True, check=False, timeout=30,
    )
    assert result.returncode == 1
    assert result.stderr.strip().endswith("provisioning is retired.")
