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
    "payment_owner.erase_test_connect_access" + _SCOPED_SIGNATURE,
    "plane_owner.erase_test_expired_callback_claims" + _SCOPED_SIGNATURE,
    "plane_owner.erase_test_personal_associations" + _SCOPED_SIGNATURE,
    "user_owner.erase_test_subscription_links" + _SCOPED_SIGNATURE,
)


async def worker_ready(connection):
    """Verify the effective worker role and the database's current owner coverage."""
    allowed = await connection.scalar(text("""
        SELECT has_schema_privilege(current_user, 'payment_owner', 'USAGE')
        AND has_schema_privilege(current_user, 'plane_owner', 'USAGE')
        AND NOT EXISTS (
            SELECT 1 FROM unnest(CAST(:signatures AS text[])) AS required(signature)
            WHERE has_function_privilege(current_user, to_regprocedure(required.signature), 'EXECUTE')
                IS DISTINCT FROM true
        ) AND NOT EXISTS (
            SELECT 1 FROM pg_roles AS role
            CROSS JOIN pg_namespace AS owner
            WHERE (pg_has_role(session_user, role.oid, 'SET') OR role.rolname = current_user)
              AND owner.nspname IN ('user_owner', 'payment_owner', 'plane_owner')
              AND (has_schema_privilege(role.oid, owner.oid, 'CREATE') OR EXISTS (
                  SELECT 1 FROM pg_class AS source
                  WHERE source.relnamespace = owner.oid AND source.relkind IN ('r', 'p', 'v', 'm', 'f')
                    AND (owner.nspname <> 'user_owner' OR source.relname IN (
                        'split_financial_sources', 'split_financial_delete_permissions'
                    ))
                    AND (has_table_privilege(role.oid, source.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                         OR has_any_column_privilege(role.oid, source.oid, 'SELECT,INSERT,UPDATE,REFERENCES'))
              ))
        )
    """), {"signatures": list(WORKER_FUNCTIONS)})
    if allowed is not True:
        return False
    await connection.execute(text("SELECT user_owner.account_require_split_financial_coverage()"))
    return True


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


async def erase_connect_access(session, scope):
    return await _erase_associations(session, scope, "payment_owner.erase_test_connect_access")


async def erase_personal_links(session, scope):
    subscriptions = await _erase_associations(session, scope, "user_owner.erase_test_subscription_links")
    if scope["tenant"] is None:
        return subscriptions
    plane = await _erase_associations(session, scope, "plane_owner.erase_test_personal_associations")
    payment = await erase_connect_access(session, scope)
    return subscriptions and plane and payment


async def _erase_associations(session, scope, function):
    result = await session.execute(text(f"""
        SELECT processed, remaining FROM {function}(:subject, :closed_at, CAST(:tenant AS uuid), :epoch, :limit)
    """), scope)
    processed, remaining = result.one()
    if (type(processed) is not int or not 0 <= processed <= scope["limit"]
            or type(remaining) is not bool):
        raise ValueError("Invalid native association erasure result")
    return not remaining
