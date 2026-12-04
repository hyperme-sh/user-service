"""Shared TEST self-service requires a positive identity-owner decision."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from controlplane_api.config import settings
from fastapi import FastAPI, HTTPException
from user_service import closure_actions as actions
from user_service._startup_contract import PRODUCTION_PORTAL_ISSUER, TEST_ISSUER
from user_service.closure_directory import DirectoryNotFound, identity_record
from user_service.closure_jobs import DISPOSABLE_TEST_EFFECT

MARKER = "account_closure_disposable_test_renter"
CONFIRMATION = {"confirmation": "CLOSE MY ACCOUNT"}


@pytest.fixture
async def contract(monkeypatch):
    rows = {}
    subject = "signed-in-subject"
    identity = {"id": subject, "enabled": True, "email": "nightly-renter-spoof@test.hyperme.sh"}
    lookup = AsyncMock(side_effect=lambda target: identity_record(identity, target))

    @asynccontextmanager
    async def transaction():
        yield SimpleNamespace(get=AsyncMock(side_effect=lambda model, key: rows.get(key)))

    async def persist(target, actor, source, *, disposable_test_renter=False):
        effects = {"processor_version": 1}
        if disposable_test_renter:
            effects[DISPOSABLE_TEST_EFFECT] = True
        rows[target] = SimpleNamespace(
            subject=target, state="closing", requested_at=datetime.now(UTC),
            requested_by=actor, source=source, closed_at=None, profile_deleted_at=None,
            financial_deleted_at=None, financial_hold=False, effects=effects,
        )

    store = SimpleNamespace(
        transaction=transaction, request=AsyncMock(side_effect=persist),
        directory=SimpleNamespace(lookup=lookup),
    )
    monkeypatch.setattr(settings, "keycloak_issuer", TEST_ISSUER)
    monkeypatch.setattr(actions, "jobs", lambda request: store)
    monkeypatch.setattr(actions, "identity_retired_at", AsyncMock(return_value=None))
    # Simulate validated native identity. Other JWT claims never supply eligibility.
    validator = SimpleNamespace(validate=AsyncMock(return_value={"sub": subject, MARKER: ["true"]}))
    monkeypatch.setattr(actions, "get_keycloak_jwt_validator", lambda: validator)
    app = FastAPI()
    app.include_router(actions.router)
    monkeypatch.setenv("ACCOUNT_CLOSURE_ACTIONS_ENABLED", "true")
    monkeypatch.setenv("ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED", "true")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test",
        headers={"Authorization": "Bearer validated-native"},
    ) as client:
        yield client, subject, identity, store, rows


@pytest.mark.parametrize("attrs", [
    {}, {MARKER: "true"}, {MARKER: [True]}, {MARKER: ["true", "false"]},
    {MARKER: ["true"], "account_closure_protected": ["true"]},
])
async def test_refuses_unmarked_protected_and_malformed_eligibility(contract, attrs):
    client, subject, identity, store, rows = contract
    identity["attributes"] = attrs
    result = await client.post("/me/account-closure", json=CONFIRMATION)
    assert result.status_code == 403
    assert result.headers["cache-control"] == "no-store"
    assert subject not in rows
    store.directory.lookup.assert_awaited_once_with(subject)
    store.request.assert_not_awaited()


async def test_marked_subject_admits_once_and_retries_after_directory_removal(contract):
    client, subject, identity, store, rows = contract
    identity["attributes"] = {MARKER: ["true"]}
    spoof = await client.post("/me/account-closure", json={**CONFIRMATION, "subject": "another"})
    assert spoof.status_code == 422
    first = await client.post("/me/account-closure", json=CONFIRMATION)
    assert first.status_code == 202 and first.json()["subject"] == subject
    assert rows[subject].effects[DISPOSABLE_TEST_EFFECT] is True
    store.directory.lookup.side_effect = DirectoryNotFound()
    retry = await client.post("/me/account-closure", json=CONFIRMATION)
    assert retry.status_code == 202 and retry.json() == first.json()
    store.directory.lookup.assert_awaited_once_with(subject)
    store.request.assert_awaited_once_with(subject, subject, "self_service", disposable_test_renter=True)


async def test_refuses_existing_unverified_root_in_test(contract, monkeypatch):
    client, subject, _, store, _ = contract
    monkeypatch.setattr(settings, "keycloak_issuer", PRODUCTION_PORTAL_ISSUER)
    assert (await client.post("/me/account-closure", json=CONFIRMATION)).status_code == 202
    store.request.assert_awaited_once_with(subject, subject, "self_service")
    monkeypatch.setattr(settings, "keycloak_issuer", TEST_ISSUER)
    assert (await client.post("/me/account-closure", json=CONFIRMATION)).status_code == 403
    assert store.request.await_count == 1


async def test_operator_cannot_create_a_closure_the_split_worker_cannot_process(monkeypatch):
    monkeypatch.setattr(settings, "keycloak_issuer", TEST_ISSUER)
    store = SimpleNamespace(directory=SimpleNamespace(lookup=AsyncMock()), request=AsyncMock())

    with pytest.raises(HTTPException) as error:
        await actions.submit(store, "marked-renter", "validated-operator", "operator")

    assert error.value.status_code == 403
    assert error.value.headers["Cache-Control"] == "no-store"
    store.directory.lookup.assert_not_awaited()
    store.request.assert_not_awaited()
