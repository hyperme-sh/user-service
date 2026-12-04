"""Exercise the production User inbox contract through the disposable CI pool."""

import asyncio
import json
import os
import uuid
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from api.infrastructure.persistence.db_session import get_db_session
from asgi_lifespan import LifespanManager
from controlplane_api import audit_files
from controlplane_api.config import settings
from controlplane_events.envelope import ControlPlaneEventEnvelope
from controlplane_events.owner_schema import migrate
from controlplane_events.payloads.payment_events import PaymentSucceededPayload
from sqlalchemy import create_engine, text

from user_service.app import create_app
from user_service.infrastructure import payment_succeeded_consumer as payment_inbox


@pytest.mark.asyncio
async def test_two_concurrent_paid_inbox_deliveries_commit_through_two_backends(monkeypatch, tmp_path):
    direct = create_engine(os.environ["INBOX_TEST_DATABASE_URL"])
    tenants = [uuid.uuid4(), uuid.uuid4()]
    try:
        migrate(
            direct,
            revision="0001_owner_schema",
            ddl=Path(__file__).with_name("fixtures").joinpath("owner-schema.sql").read_text(),
        )
        with direct.begin() as db:
            db.execute(
                text("INSERT INTO tenants (id, name, is_active) VALUES (:id, :name, true)"),
                [{"id": tenant_id, "name": str(tenant_id)} for tenant_id in tenants],
            )
    finally:
        direct.dispose()

    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(mode=0o700)
    monkeypatch.setattr(audit_files, "directory", lambda: audit_dir)

    token_file = tmp_path / "producer-tokens.json"
    token_file.write_text(json.dumps({"payment-service": "test-payment-producer"}))
    monkeypatch.setenv("EVENT_PRODUCER_TOKENS_FILE", str(token_file))
    monkeypatch.setattr(settings, "database_url", os.environ["INBOX_TEST_POOLER_URL"])
    backends = {}
    both_running = asyncio.Barrier(2)

    async def owned_paid_invoice(tenant_id, _billing_record_id):
        session = get_db_session()
        backend, scoped_tenant = (
            await session.execute(
                text("SELECT pg_backend_pid(), current_setting('app.current_tenant_id')")
            )
        ).one()
        assert scoped_tenant == str(tenant_id)
        assert tenant_id not in backends
        backends[tenant_id] = backend
        await both_running.wait()
        return SimpleNamespace(eligible=True, user_id=None)

    monkeypatch.setattr(payment_inbox, "invoice_entitlement", owned_paid_invoice)
    app = create_app()
    events = {
        tenant_id: (
            uuid.uuid4(),
            ControlPlaneEventEnvelope(
                event_type="payment.succeeded.v3",
                service="payment-service",
                tenant_id=tenant_id,
                payload=PaymentSucceededPayload(
                    tenant_id=tenant_id,
                    billing_record_id=uuid.uuid4(),
                    currency="usd",
                ).to_envelope_payload(),
            ),
        )
        for tenant_id in tenants
    }

    async with LifespanManager(app):
        engine = app.state.async_engine
        assert engine.pool.size() == 2
        assert app.state.event_consumer.engine.pool is engine.pool
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            async def deliver(event_id, envelope):
                result = await client.post(
                    "/api/v1/internal/events",
                    headers={
                        "Authorization": "Bearer test-payment-producer",
                        "Idempotency-Key": str(event_id),
                    },
                    json={"event_id": str(event_id), "envelope": envelope.model_dump(mode="json")},
                )
                result.raise_for_status()
                return result.json()

            async with asyncio.timeout(15):
                responses = await asyncio.gather(*(deliver(*event) for event in events.values()))
                duplicate = await deliver(*events[tenants[0]])

        assert responses == [
            {"committed": True, "duplicate": False, "event_id": str(event_id)}
            for event_id, _ in events.values()
        ]
        assert duplicate == {
            "committed": True, "duplicate": True, "event_id": str(events[tenants[0]][0]),
        }
        assert backends.keys() == events.keys()
        assert len(set(backends.values())) == 2

        for tenant_id, (event_id, _) in events.items():
            async with engine.begin() as db:
                await db.execute(
                    text("SELECT set_config('app.current_tenant_id', :tenant, true)"),
                    {"tenant": str(tenant_id)},
                )
                assert await db.scalar(text("SELECT event_id FROM event_inbox")) == event_id
                plan = (
                    await db.execute(text("""
                        SELECT s.plan_id, s.is_trial, s.plan_level
                        FROM subscription_plans AS s
                        JOIN tenants AS t ON t.subscription_id = s.id
                        WHERE t.id = :tenant
                    """), {"tenant": tenant_id})
                ).one()
                assert tuple(plan) == ("payment_succeeded", False, {"premium": 2})
