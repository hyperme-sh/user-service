import json
from unittest.mock import Mock

import pytest

from user_service import fixture_bootstrap


@pytest.fixture
def fixture_cli(tmp_path, monkeypatch):
    paths = {}
    for name in ("manifest", "subject-bindings", "database-url-file"):
        paths[name] = tmp_path / name
        paths[name].write_text("fixture", encoding="utf-8")
    seed = Mock(return_value={"status": "written"})
    create_engine = Mock()
    monkeypatch.setattr(fixture_bootstrap, "seed", seed)
    monkeypatch.setattr(fixture_bootstrap, "create_engine", create_engine)
    argv = [
        arg
        for name, path in paths.items()
        for arg in (f"--{name}", str(path))
    ]
    argv += ["--generation", "g", "--issuer", "issuer", "--manifest-sha256", "a" * 64, "--source-sha", "b" * 40]
    return argv, seed, create_engine


def test_fixture_creates_one_private_output(fixture_cli, tmp_path):
    argv, seed, create_engine = fixture_cli
    output = tmp_path / "result.json"
    fixture_bootstrap.main([*argv, "--receipt", str(output)])
    assert json.loads(output.read_bytes()) == {"status": "written"}
    assert output.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        fixture_bootstrap.main([*argv, "--receipt", str(output)])
    seed.assert_called_once()
    create_engine.assert_called_once()


def test_fixture_rejects_linked_output_parent(fixture_cli, tmp_path):
    argv, seed, _ = fixture_cli
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        fixture_bootstrap.main([*argv, "--receipt", str(alias / "result.json")])
    seed.assert_not_called()
    assert not list(real.iterdir())


def test_fixture_failure_clears_output(fixture_cli, tmp_path):
    argv, seed, create_engine = fixture_cli
    output = tmp_path / "result.json"
    seed.side_effect = ValueError("fixture write failed")
    with pytest.raises(ValueError, match="fixture write failed"):
        fixture_bootstrap.main([*argv, "--receipt", str(output)])
    assert not output.exists()
    create_engine.return_value.dispose.assert_called_once()
