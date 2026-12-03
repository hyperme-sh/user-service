"""Scoped calls to the canonical TEST financial owners."""

from __future__ import annotations

from sqlalchemy import text


BATCH_SIZE = 100

_PLATFORM_DISCOVERY = (
    ("payment_owner.discover_billing_closure_sources", True),
    ("payment_owner.discover_direct_payment_closure_sources", False),
)
_TENANT_DISCOVERY = _PLATFORM_DISCOVERY + (
    ("payment_owner.discover_inherited_payment_closure_sources", True),
    ("plane_owner.discover_lease_closure_sources", False),
    ("plane_owner.discover_subject_closure_sources", False),
    ("plane_owner.discover_inherited_plane_closure_sources", True),
)

_SCOPED_SIGNATURE = "(text,timestamptz,uuid,bigint,integer)"
WORKER_FUNCTIONS = (
    *(name + _SCOPED_SIGNATURE for name, _ in _TENANT_DISCOVERY),
    "payment_owner.erase_test_expired_payer_risk(text,timestamptz,bigint)",
    "plane_owner.erase_test_expired_callback_claims" + _SCOPED_SIGNATURE,
)


def scope_values(row, tenant):
    if row.closed_at is None or row.state not in {"closed", "deleting"}:
        raise ValueError("Verified split closure scope required")
    return {
        "subject": row.subject,
        "closed_at": row.closed_at,
        "tenant": tenant,
        "epoch": row.financial_epoch,
        "limit": BATCH_SIZE,
    }


async def lock_scope(session, scope):
    # The billing entry point obtains the coordinator locks even for an empty
    # scope. The worker needs only its existing native EXECUTE grant.
    await session.execute(text("""
        SELECT matched FROM payment_owner.discover_billing_closure_sources(
            :subject, :closed_at, CAST(:tenant AS uuid), :epoch, 1
        )
    """), scope)


async def source_free(session, scope):
    """A bounded, complete zero is required from every owner in this scope."""
    sources = _PLATFORM_DISCOVERY if scope["tenant"] is None else _TENANT_DISCOVERY
    for function, has_unresolved in sources:
        columns = "matched, unresolved, more" if has_unresolved else "matched, false AS unresolved, more"
        result = await session.execute(
            text(f"SELECT {columns} FROM {function}(:subject, :closed_at, CAST(:tenant AS uuid), :epoch, :limit)"),
            scope,
        )
        matched, unresolved, more = result.one()
        if type(matched) is not int or not 0 <= matched <= BATCH_SIZE:
            raise ValueError("Invalid native split financial inventory")
        if type(unresolved) is not bool or type(more) is not bool:
            raise ValueError("Invalid native split financial inventory")
        if matched or unresolved or more:
            return False
    return True


async def erase_expired(session, scope):
    """Use only owner-scoped expiry operations that exist in the split schema."""
    if scope["tenant"] is None:
        statement = text("""
            SELECT payment_owner.erase_test_expired_payer_risk(:subject, :closed_at, :epoch)
        """)
        maximum = 1
    else:
        statement = text("""
            SELECT plane_owner.erase_test_expired_callback_claims(
                :subject, :closed_at, CAST(:tenant AS uuid), :epoch, :limit
            )
        """)
        maximum = BATCH_SIZE
    removed = await session.scalar(statement, scope)
    if type(removed) is not int or not 0 <= removed <= maximum:
        raise ValueError("Invalid native split financial erasure count")
    return removed
