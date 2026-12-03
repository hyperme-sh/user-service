"""Fail closed before public closure enforcement uses a privileged database role."""

from __future__ import annotations

from controlplane_identity.account_lifecycle import enforcement_enabled, service_url
from sqlalchemy import text

from user_service.closure_contracts import shared_test_issuer

# The public service may read exact retirement markers for membership admission;
# durable closure state and retirement writes belong to the private authority.
_PRIVATE_TABLES = (
    "public.account_lifecycles",
    "public.account_lifecycle_scopes",
    "public.identity_retirements",
    "public.account_financial_source_bindings",
    "public.account_financial_fence_versions",
    "public.account_financial_transitions",
    "public.financial_accounting_totals",
    "public.account_test_data_policy",
    "public.account_test_delete_capabilities",
    "public.account_test_delete_guard_originals",
    "public.account_test_policy_originals",
)
_PRIVATE_FUNCTIONS = (
    "public.account_check_closure_worker_installation()",
    "public.account_merge_anonymous_total(text,text,text,numeric)",
    "public.account_issue_financial_transition(text,timestamp with time zone,uuid,text[],text,text,text,jsonb,jsonb,bigint)",
    "public.hypermesh_erase_personal_host_associations(text,timestamp with time zone,uuid,integer)",
    "public.hypermesh_erase_personal_runtime(text,timestamp with time zone,uuid,integer)",
    "public.hypermesh_erase_personal_device_reviewers(text,timestamp with time zone,uuid,integer)",
    "public.payment_erase_personal_access(text,timestamp with time zone,uuid,integer)",
    "public.account_finish_source_free_closure(text,timestamp with time zone,bigint)",
    "public.payment_erase_expired_payer_risk(text,timestamp with time zone,integer)",
    "public.account_erase_personal_company_creators(text,timestamp with time zone,uuid,integer)",
)
_SPLIT_PRIVATE_TABLES = (
    "user_owner.account_lifecycles",
    "user_owner.account_lifecycle_scopes",
    "user_owner.identity_retirements",
    "user_owner.split_financial_sources",
    "user_owner.split_financial_delete_permissions",
)


async def check_public_database(engine):
    if not enforcement_enabled():
        return
    service_url("ACCOUNT_CLOSURE_AUTHORITY_URL")
    async with engine.begin() as connection:
        await connection.execute(text("SET LOCAL statement_timeout='5000ms'"))
        split_test = engine.url.database == "controlplane_test_v1"
        if split_test and (not shared_test_issuer() or await connection.scalar(text(
            "SELECT current_database()='controlplane_test_v1' AND current_schema()='user_owner'"
        )) is not True):
            raise RuntimeError("Canonical TEST User schema required")
        private_tables = _SPLIT_PRIVATE_TABLES if split_test else _PRIVATE_TABLES
        marker = "user_owner.identity_retirements" if split_test else "public.identity_retirements"
        roles = (await connection.execute(text(
            "SELECT rolname,(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_catalog.pg_roles "
            "WHERE pg_has_role(session_user,oid,'SET') OR rolname=current_user LIMIT 1001"
        ))).all()
        if not roles or len(roles) > 1000:
            raise RuntimeError("Public closure database role inventory unavailable")
        for name, privileged in roles:
            if privileged:
                raise RuntimeError("Public closure database role is privileged")
            if split_test and await connection.scalar(text(
                "SELECT has_schema_privilege(:role,'user_owner','CREATE')"
            ), {"role": name}) is not False:
                raise RuntimeError("Public closure database role can create private schema objects")
            for table in private_tables:
                # Missing tables fail closed. Check column grants too: a grant
                # on financial_hold alone is enough to bypass a preservation hold.
                privileges = "INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER"
                columns = "INSERT,UPDATE,REFERENCES"
                if table not in {marker, "public.financial_accounting_totals"}:
                    # Raw global lifecycle/source inventories also stay private.
                    # Retirement admission and anonymous accounting reads contain
                    # none of those resource or financial-source inventories.
                    privileges += ",SELECT"
                    columns += ",SELECT"
                if await connection.scalar(text(
                    "SELECT has_table_privilege(:role,:table,:privileges) "
                    "OR has_any_column_privilege(:role,:table,:columns)"
                ), {"role": name, "table": table, "privileges": privileges, "columns": columns}) is not False:
                    raise RuntimeError("Public closure database role can access private state")
            for signature in () if split_test else _PRIVATE_FUNCTIONS:
                if await connection.scalar(text(
                    "SELECT has_function_privilege(:role,CAST(:signature AS regprocedure),'EXECUTE')"
                ), {"role": name, "signature": signature}) is not False:
                    raise RuntimeError("Public closure database role can execute private work")
            # Inspect installed native definer functions too; a selective grant
            # or a future owner entrypoint must not bypass a fixed name list.
            if await connection.scalar(text(
                "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p "
                "JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname=ANY(CAST(:schemas AS text[])) AND p.prosecdef "
                "AND p.proname ~ :pattern "
                "AND has_function_privilege(:role,p.oid,'EXECUTE'))"
            ), {
                "role": name,
                "schemas": ["user_owner", "payment_owner", "plane_owner"] if split_test else ["public"],
                "pattern": r"^(account_|split_financial_|discover_.*closure_sources$|erase_test_)"
                if split_test else r"^(account_|payment_|hypermesh_|platform_)",
            }) is not False:
                raise RuntimeError("Public closure database role can execute native definer work")
        if await connection.scalar(text(
            "SELECT has_table_privilege(current_user,:marker,'SELECT')"
        ), {"marker": marker}) is not True:
            raise RuntimeError("Public closure database role cannot read retirement markers")
