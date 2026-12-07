"""Readiness contract for the production authority seal and TEST separation."""

from unittest.mock import AsyncMock, Mock

import pytest

from user_service.scoped_database import check, check_authority_seal


GENERATION = "production-v1"
MANIFEST = "a" * 64


@pytest.fixture
def db(monkeypatch):
    for setting in ("USER_TEST_FIXTURE_GENERATION", "USER_TEST_FIXTURE_SHA256", "USER_TEST_SEED_COMPATIBILITY"):
        monkeypatch.delenv(setting, raising=False)
    return Mock(execute=AsyncMock(return_value=Mock()))


async def test_production_accepts_exact_seal(db):
    db.execute.return_value.one_or_none.return_value = (GENERATION, MANIFEST)

    await check_authority_seal(db, GENERATION, MANIFEST)

    db.execute.assert_awaited_once()
    assert str(db.execute.await_args.args[0]) == (
        "SELECT generation,manifest_sha256 FROM authority_fixture_generation"
    )


@pytest.mark.parametrize("row", [None, ("production-v2", MANIFEST), (GENERATION, "b" * 64)])
async def test_production_refuses_missing_or_mismatched_seal(db, row):
    db.execute.return_value.one_or_none.return_value = row
    with pytest.raises(RuntimeError, match="production authority seal differs"):
        await check_authority_seal(db, GENERATION, MANIFEST)


@pytest.mark.parametrize("generation,manifest", [
    (None, MANIFEST), (GENERATION, None), ("test-reset-v1", MANIFEST),
    (GENERATION, "not-a-digest"), ("", ""),
])
async def test_production_requires_complete_valid_inputs(db, generation, manifest):
    with pytest.raises(RuntimeError, match="Exact production generation and manifest"):
        await check_authority_seal(db, generation, manifest)
    db.execute.assert_not_awaited()


@pytest.mark.parametrize("setting", [
    "USER_TEST_FIXTURE_GENERATION", "USER_TEST_FIXTURE_SHA256", "USER_TEST_SEED_COMPATIBILITY",
])
async def test_production_refuses_mixed_test_bindings(db, monkeypatch, setting):
    monkeypatch.setenv(setting, "test-setting")
    with pytest.raises(RuntimeError, match="readiness bindings cannot be combined"):
        await check_authority_seal(db, GENERATION, MANIFEST)
    db.execute.assert_not_awaited()


async def test_production_seal_binding_requires_scoped_authority(monkeypatch):
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "0")
    monkeypatch.setenv("USER_PRODUCTION_AUTHORITY_GENERATION", GENERATION)
    monkeypatch.setenv("USER_PRODUCTION_AUTHORITY_MANIFEST_SHA256", MANIFEST)
    engine = Mock()

    with pytest.raises(RuntimeError, match="requires scoped authority"):
        await check(engine)
    engine.begin.assert_not_called()
