"""Keep both TEST provisioning commands usable after a rebuild."""
import json
import sys
from unittest.mock import Mock

import pytest

from user_service import registration_ban_fixture, startup_github_fixture


@pytest.mark.parametrize("synthetic", [False, True])
def test_broker_command_requires_the_matching_flag(tmp_path, monkeypatch, synthetic):
    command = startup_github_fixture
    github = "USER_TEST_GITHUB_MEMBER_ENABLED"
    nightly = "USER_TEST_NIGHTLY_MEMBER_ENABLED"
    activation = {"tenant_id": "fixture-tenant"}
    broker = {"provider": "startup-nightly" if synthetic else "github"}
    source = tmp_path / "declaration.json"
    source.write_text(json.dumps({"activation": activation, "broker": broker}))
    args = [command.__name__, "--input", str(source)]
    if synthetic:
        args.append("--synthetic")
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.setenv("USER_FIXTURE_DATABASE_URL", "fixture-url")
    monkeypatch.setenv(github, "1" if synthetic else "0")
    monkeypatch.setenv(nightly, "0" if synthetic else "1")
    connect = Mock()
    provision = Mock(return_value={"status": "provisioned"})
    monkeypatch.setattr(command, "create_engine", connect)
    monkeypatch.setattr(command, "provision", provision)

    with pytest.raises(ValueError, match="Explicit TEST fixture"):
        command.main()
    connect.assert_not_called()

    monkeypatch.setenv(nightly if synthetic else github, "1")
    monkeypatch.setenv(github if synthetic else nightly, "0")
    command.main()
    connect.assert_called_once_with("fixture-url")
    provision.assert_called_once_with(connect.return_value, activation, broker, synthetic=synthetic)
    connect.return_value.dispose.assert_called_once_with()


def test_registration_command_uses_owner_url_file(tmp_path, monkeypatch):
    command = registration_ban_fixture
    activation = {"purpose": command.PURPOSE}
    observation = {"subject": command.SUBJECT}
    source = tmp_path / "declaration.json"
    source.write_text(json.dumps({"activation": activation, "observation": observation}))
    url = tmp_path / "owner-url"
    url.write_text("fixture-owner-url\n")
    monkeypatch.setattr(sys, "argv", [
        command.__name__, "--input", str(source), "--database-url-file", str(url),
    ])
    connect = Mock()
    provision = Mock(return_value={"purpose": command.PURPOSE})
    monkeypatch.setattr(command, "create_engine", connect)
    monkeypatch.setattr(command, "provision", provision)

    command.main()
    connect.assert_called_once_with("fixture-owner-url")
    provision.assert_called_once_with(connect.return_value, activation, observation)
    connect.return_value.dispose.assert_called_once_with()
