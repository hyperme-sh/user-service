"""The nested ban contract inherits the service's uv dependency metadata."""

from pathlib import Path
import tomllib


def test_inherited_dependency_metadata_matches_both_locks():
    service = Path(__file__).resolve().parents[1] / "core/user-service"
    project = tomllib.loads((service / "pyproject.toml").read_text())
    metadata = project["tool"]["uv"]["dependency-metadata"]
    for path in (service / "uv.lock", service / "contracts/uv.lock"):
        lock = tomllib.loads(path.read_text())
        assert lock["manifest"]["dependency-metadata"] == metadata, path
