"""Private bounded closure worker; whole financial completion remains gated."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import signal
import sys

import httpx
from controlplane_identity.account_lifecycle import (
    enforcement_enabled,
    service_secret,
    service_url,
)
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError, DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from user_service.closure_clients import ClosureOwners
from user_service.closure_contracts import shared_test_issuer
from user_service.closure_erasure import PersonalErasure
from user_service.closure_idp import KeycloakClosureClient
from user_service.closure_jobs import ClosureClaimLost, ClosureJobs
from user_service.closure_processor import ClosureProcessor
from user_service.split_closure_finances import WORKER_FUNCTIONS

HEARTBEAT_SECONDS = 15
SPLIT_TEST_DATABASE = "controlplane_test_v1"


class WorkerUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("Account closure worker unavailable")


def closure_engine():
    url = make_url(database_url())
    options = {}
    if url.database == SPLIT_TEST_DATABASE:
        if not shared_test_issuer() or url.query:
            raise WorkerUnavailable()
        options["connect_args"] = {"server_settings": {"search_path": "user_owner, pg_temp"}}
    return create_async_engine(url, pool_pre_ping=True, echo=False, **options)


async def check_authority_database(engine):
    if engine.url.database != SPLIT_TEST_DATABASE:
        await check_database(engine)
        return

    if not shared_test_issuer():
        raise WorkerUnavailable()
    async with engine.begin() as connection:
        await connection.execute(text("SET LOCAL statement_timeout='5000ms'"))
        await connection.execute(text("SELECT test_authority.require_test_database()"))
        authorized = await connection.scalar(text("""
            SELECT current_database() = 'controlplane_test_v1'
                AND current_schema() = 'user_owner'
                AND NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_roles AS role
                    WHERE (pg_has_role(session_user, role.oid, 'SET') OR role.rolname = current_user)
                      AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole
                           OR role.rolcreatedb OR role.rolreplication
                           OR has_schema_privilege(role.oid, 'user_owner', 'CREATE'))
                )
                AND has_table_privilege(current_user, 'user_owner.account_lifecycles', 'SELECT')
                AND has_table_privilege(current_user, 'user_owner.account_lifecycles', 'INSERT')
                AND has_table_privilege(current_user, 'user_owner.account_lifecycles', 'UPDATE')
                AND has_table_privilege(current_user, 'user_owner.account_lifecycle_scopes', 'SELECT')
                AND has_table_privilege(current_user, 'user_owner.identity_retirements', 'SELECT')
                AND has_table_privilege(current_user, 'user_owner.identity_retirements', 'INSERT')
        """))
        if authorized is not True:
            raise WorkerUnavailable()


async def check_database(engine):
    """A tenant reader must never interpret RLS-hidden lifecycle rows as empty."""
    async with engine.begin() as connection:
        await connection.execute(text("SET LOCAL lock_timeout='2000ms'"))
        await connection.execute(text("SET LOCAL statement_timeout='10000ms'"))
        privileged = await connection.scalar(
            text(
                "SELECT rolsuper OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user"
            )
        )
        if privileged is not True:
            raise WorkerUnavailable()
        await connection.execute(text("SET LOCAL row_security=off"))
        # Resolve and check the private entrypoints before claiming any work.
        for signature in (
            "public.account_require_financial_inventory(text,timestamp with time zone)",
            "public.account_finish_source_free_closure(text,timestamp with time zone,bigint)",
            "public.payment_erase_expired_payer_risk(text,timestamp with time zone,integer)",
            "public.account_erase_personal_company_creators(text,timestamp with time zone,uuid,integer)",
        ):
            if (
                await connection.scalar(
                    text(
                        "SELECT has_function_privilege(current_user,CAST(:signature AS regprocedure),'EXECUTE')"
                    ),
                    {"signature": signature},
                )
                is not True
            ):
                raise WorkerUnavailable()
        from user_service.test_retention import database_test_data

        try:
            test_data = await database_test_data(connection)
            if test_data:
                if await connection.scalar(text(
                    "SELECT to_regprocedure('public.account_test_stripe_metadata(jsonb)') IS NOT NULL"
                )) is not True:
                    raise ValueError("Current private TEST provenance authority unavailable")
                for signature in (
                    "public.account_lock_test_data_policy()",
                    "public.account_lock_test_financial_sources(text,timestamptz)",
                    "public.account_stage_test_delete(text,timestamptz,oid,text,oid,text)",
                    "public.account_delete_test_financial_row(text,timestamptz,oid,text)",
                    "public.account_clear_test_delete_capabilities()",
                    "public.account_reconcile_test_financial_bindings(text,timestamptz)",
                ):
                    if (
                        await connection.scalar(
                            text(
                                "SELECT has_function_privilege(current_user,CAST(:signature AS regprocedure),'EXECUTE')"
                            ),
                            {"signature": signature},
                        )
                        is not True
                    ):
                        raise ValueError("Private TEST owner authority unavailable")
                superuser = await connection.scalar(
                    text(
                        "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user"
                    )
                )
                if superuser is not True:
                    if await connection.scalar(text(
                        "SELECT has_table_privilege(current_user,'public.account_test_delete_capabilities','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(current_user,'public.account_test_delete_capabilities','SELECT,INSERT,UPDATE,REFERENCES')"
                    )) is not False:
                        raise ValueError("Direct TEST capability access is forbidden")
                    from user_service.financial_test_cleanup import financial_tables

                    if (
                        await connection.scalar(
                            text(
                                "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=ANY(CAST(:names AS text[])) AND (has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE')))"
                            ),
                            {
                                "names": [
                                    *financial_tables(),
                                    "account_financial_source_bindings",
                                ]
                            },
                        )
                        is not False
                    ):
                        raise ValueError("Direct TEST financial writes are forbidden")
        except ValueError:
            raise WorkerUnavailable() from None
        # Installed producer coverage is mandatory even when there are no roots.
        await connection.execute(
            text("SELECT public.account_check_closure_worker_installation()")
        )
        await connection.execute(
            text("SELECT subject FROM public.account_lifecycles LIMIT 1")
        )


async def check_split_worker_database(engine):
    await check_authority_database(engine)
    async with engine.begin() as connection:
        await connection.execute(text("SET LOCAL statement_timeout='5000ms'"))
        allowed = await connection.scalar(text("""
            SELECT NOT EXISTS (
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
            raise WorkerUnavailable()
        await connection.execute(text("SELECT user_owner.account_require_split_financial_coverage()"))


class ClosureWorker:
    def __init__(self, jobs, identity, owners, *, split_test=False):
        self.jobs = jobs
        self.processor = ClosureProcessor(jobs, identity, owners)
        self.personal = PersonalErasure(jobs, identity, owners)
        self.split_test = split_test

    async def _erase_split_profiles(self, work):
        work = await self.jobs.start_erasure(work)
        scopes = (None, *self.jobs.completed_tenants(work))
        ready = True
        for tenant in scopes:
            if not await self.jobs.reconcile_split_financial_scope(work, tenant):
                ready = False
        if ready:
            for tenant in scopes:
                await self.jobs.purge_profile(work, tenant, split_test=True)
            work = await self.jobs.profiles_erased(work)
        # The remaining personal owners and final completion need their own
        # split-schema calls. A removed User profile cannot stand in for them.
        await self.jobs.release(work, error="owner_unavailable")

    async def _dispatch(self, work):
        if work.state == "closing":
            await self.processor.close(work)
        elif work.state in {"closed", "deleting"}:
            if self.split_test:
                await self._erase_split_profiles(work)
                return
            test_data = await self.jobs.test_data_enabled()
            if test_data:
                # Capture and erase original financial roots before profile
                # anonymization removes direct payer aliases. Financial-only
                # holds/settlement waits never extend TEST erasure.
                from user_service.closure_inventory import FinancialInventory

                if not await FinancialInventory(self.jobs).prepare(work):
                    await self.jobs.release(work, error="owner_unavailable")
                    return
                receipt = await self.jobs.erase_test_finances(work)
                if not receipt["roots_complete"] or (
                    work.effects.get("personal_owners_erased") is True
                    and not receipt["complete"]
                ):
                    await self.jobs.release(work, error="owner_unavailable")
                    return
            if work.effects.get("personal_owners_erased") is True:
                await self.jobs.erase_payer_risk(work)
                receipt = await self.jobs.finish_source_free(work)
                if not receipt["complete"]:
                    await self.jobs.release(work, error="deadline_pending")
            else:
                await self.personal.erase(work)
        else:
            # Financial expiry needs its own owner implementation and proofs.
            # Neither an absent producer nor a completed personal stage is zero.
            await self.jobs.release(work, error="deadline_pending")

    async def _renew(self, work):
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            await self.jobs.heartbeat(work)

    async def run_one(self):
        work = await self.jobs.claim()
        if work is None:
            return False
        operation = asyncio.create_task(self._dispatch(work))
        renewal = asyncio.create_task(self._renew(work))
        try:
            done, _ = await asyncio.wait(
                (operation, renewal), return_when=asyncio.FIRST_COMPLETED
            )
            if operation in done:
                await operation
            else:
                # Cancel in-flight HTTP work before retrying or relinquishing
                # authority. A replacement claimant owns all later receipts.
                await renewal
        except ClosureClaimLost:
            pass
        except asyncio.CancelledError:
            operation.cancel()
            await asyncio.gather(operation, return_exceptions=True)
            with contextlib.suppress(ClosureClaimLost, DBAPIError):
                await self.jobs.release(work, error="owner_unavailable")
            raise
        except (
            Exception
        ):  # noqa: BLE001 - sanitize private job failures without exposing payloads
            operation.cancel()
            await asyncio.gather(operation, return_exceptions=True)
            with contextlib.suppress(ClosureClaimLost):
                await self.jobs.release(work, error="owner_conflict")
        finally:
            operation.cancel()
            renewal.cancel()
            await asyncio.gather(operation, renewal, return_exceptions=True)
        return True

    async def run(self, *, max_jobs):
        if type(max_jobs) is not int or not 1 <= max_jobs <= 100:
            raise ValueError("Worker batch must contain 1 to 100 jobs")
        attempted = 0
        while attempted < max_jobs and await self.run_one():
            attempted += 1
        return attempted


def database_url():
    """Use a dedicated private DSN; never fall back to the public service DSN."""
    try:
        value = os.environ["ACCOUNT_CLOSURE_WORKER_DATABASE_URL"]
        parsed = make_url(value)
        if (
            parsed.drivername != "postgresql+asyncpg"
            or not parsed.host
            or not parsed.database
            or not parsed.username
            or not parsed.password
        ):
            raise ValueError
        return value
    except (KeyError, ValueError, ArgumentError):
        raise WorkerUnavailable() from None


async def execute(*, max_jobs):
    if (
        os.environ.get("ACCOUNT_CLOSURE_WORKER_ENABLED", "").lower() != "true"
        or not enforcement_enabled()
    ):
        raise WorkerUnavailable()
    # Validate fixed purpose credentials/destinations before acquiring a claim.
    service_secret("ACCOUNT_CLOSURE_GUARD_TOKEN")
    service_secret("ACCOUNT_CLOSURE_OPERATIONS_TOKEN")
    for name in ("ACCOUNT_CLOSURE_KEYS_URL", "ACCOUNT_CLOSURE_HYPERMESH_URL"):
        service_url(name)
    engine = closure_engine()
    try:
        split_test = engine.url.database == SPLIT_TEST_DATABASE
        if split_test:
            await check_split_worker_database(engine)
        else:
            await check_database(engine)
        async with httpx.AsyncClient(
            trust_env=False, follow_redirects=False, timeout=5
        ) as client:
            identity = KeycloakClosureClient(client)
            jobs = ClosureJobs(
                async_sessionmaker(engine, expire_on_commit=False, autoflush=False),
                disposable_test_only=split_test or shared_test_issuer(),
            )
            return await ClosureWorker(jobs, identity, ClosureOwners(client), split_test=split_test).run(
                max_jobs=max_jobs
            )
    finally:
        await engine.dispose()


async def run_command(*, max_jobs):
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    loop.add_signal_handler(signal.SIGTERM, task.cancel)
    try:
        return await execute(max_jobs=max_jobs)
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-jobs", type=int, choices=range(1, 101), default=1)
    args = parser.parse_args()
    try:
        asyncio.run(run_command(max_jobs=args.max_jobs))
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 130
    except (
        Exception
    ):  # noqa: BLE001 - sanitize private job failures without exposing payloads
        # No DSNs, provider bodies, subjects or exception traces on stdout/stderr.
        print("Account closure worker unavailable", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
