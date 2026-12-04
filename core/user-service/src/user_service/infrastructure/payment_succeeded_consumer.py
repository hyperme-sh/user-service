"""payment.succeeded.v3 → paid subscription + tenant.subscription_id."""

from __future__ import annotations

from contextlib import asynccontextmanager
from contextvars import ContextVar

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from controlplane_api.event_types import PAYMENT_SUCCEEDED_V3
from user_service.infrastructure.payment_owner import invoice_entitlement
from api.core.container import container
from api.domain.dtos.tenant_dto import UpdateTenantDto
from api.infrastructure.persistence.db_session import (
    reset_db_session,
    set_db_session,
)
from api.usecases.subscription_plan_service import SubscriptionPlanService
from api.usecases.tenant_service import TenantService
from controlplane_events.http_consumer import HttpRoutingConsumer
from controlplane_events.payloads.payment_events import PaymentSucceededPayload

USER_PAYMENT_GROUP = "user-service-controlplane-events"
DEFAULT_PAID_PLAN_ID = "payment_succeeded"
# USDC payments settle Hypermesh leases and marketplace listings. They share
# payment.succeeded.v3 with subscription invoices but never buy the plan.
# USD stablecoin leases are excluded by the authoritative billing scope below.
NON_PLAN_CURRENCIES = frozenset({"usdc"})


def grants_paid_plan(payload: PaymentSucceededPayload) -> bool:
    """Currency screen only; the handler also requires an owned paid invoice."""
    return (payload.currency or "").strip().lower() not in NON_PLAN_CURRENCIES


class _InboxEngine(AsyncEngine):
    """Expose the inbox transaction to its handler in the current task."""

    def __init__(self, engine: AsyncEngine):
        super().__init__(engine.sync_engine)
        self.connection: ContextVar[AsyncConnection] = ContextVar("payment_inbox_connection")

    @asynccontextmanager
    async def begin(self):
        async with super().begin() as connection:
            token = self.connection.set(connection)
            try:
                yield connection
            finally:
                self.connection.reset(token)


class _UserPaymentConsumer(HttpRoutingConsumer):
    def __init__(self, engine: _InboxEngine, routes):
        self.engine = engine
        self.routes = routes


def build_payment_succeeded_consumer(engine: AsyncEngine) -> HttpRoutingConsumer:
    inbox_engine = _InboxEngine(engine)

    async def on_payment_succeeded(_envelope, payload: PaymentSucceededPayload, event_id=None) -> None:
        if not grants_paid_plan(payload):
            return
        tid = payload.tenant_id
        async with AsyncSession(
            bind=inbox_engine.connection.get(),
            expire_on_commit=False,
            autoflush=False,
            join_transaction_mode="rollback_only",
        ) as session:
            tok = set_db_session(session)
            try:
                await session.execute(
                    text(
                        "SELECT set_config('app.current_tenant_id', :tid, true), "
                        "set_config('app.skip_tenant_remember', '0', true)"
                    ),
                    {"tid": str(tid)},
                )
                billing = await invoice_entitlement(tid, payload.billing_record_id)
                if not billing.eligible:
                    return
                sub_svc = container.resolve(SubscriptionPlanService)
                tenant_svc = container.resolve(TenantService)
                # Creator metadata follows the current owned ledger; queued hints
                # cannot restore an erased customer reference.
                uid = str(billing.user_id) if billing.user_id else None
                plan_uuid = await sub_svc.ensure_paid_plan_for_tenant(
                    str(tid),
                    user_id=uid,
                    plan_id=DEFAULT_PAID_PLAN_ID,
                )
                await tenant_svc.update_tenant(
                    str(tid),
                    UpdateTenantDto(subscription_id=str(plan_uuid)),
                )
                await session.flush()
            finally:
                reset_db_session(tok)

    return _UserPaymentConsumer(
        inbox_engine,
        {PAYMENT_SUCCEEDED_V3: (PaymentSucceededPayload, on_payment_succeeded)},
    )
