"""Keep historical schema fixtures isolated from the User runtime."""
import hashlib
from importlib.util import find_spec
from pathlib import Path


def test_historical_scope_fixture_is_unchanged():
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/scope-authority.sql"
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == (
        "339592b729f6f23e1b4b43aecd524fe791691b402562c7acb18c2b33eef6bda6"
    )


def test_user_has_no_baseline_or_scope_installer():
    source = Path(__file__).resolve().parents[1] / "src/user_service"
    assert not (source / "migrations").exists()
    assert find_spec("user_service.migrate") is None
    assert find_spec("user_service.scope_schema") is None
