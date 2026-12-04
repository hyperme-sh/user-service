"""Public User startup checks private split-schema privileges."""

import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock, patch

from user_service.closure_public_database import check_public_database
from user_service.closure_worker import (
    WorkerUnavailable, check_authority_database, check_split_worker_database, closure_engine,
)


class SplitClosurePublicRoleTests(unittest.IsolatedAsyncioTestCase):
    def engine(self, *, native_grant=False):
        connection = AsyncMock()
        connection.execute.return_value = Mock(all=Mock(return_value=[("user_runtime", False)]))

        async def scalar(statement, values=None):
            query = str(statement)
            if "current_schema()" in query:
                return True
            if "pg_catalog.pg_proc" in query:
                self.assertEqual(values["schemas"], ["user_owner", "payment_owner", "plane_owner"])
                self.assertIn("erase_test_", values["pattern"])
                return native_grant
            if "current_user,:marker" in query:
                self.assertEqual(values["marker"], "user_owner.identity_retirements")
                return True
            return False

        connection.scalar.side_effect = scalar

        @asynccontextmanager
        async def begin():
            yield connection

        return Mock(url=Mock(database="controlplane_test_v1"), begin=begin), connection

    @patch("user_service.closure_public_database.enforcement_enabled", return_value=True)
    @patch("user_service.closure_public_database.service_url")
    @patch("user_service.closure_public_database.shared_test_issuer", return_value=True)
    async def test_checks_split_tables_and_refuses_native_function_access(self, *_):
        engine, connection = self.engine()
        await check_public_database(engine)
        privileges = {
            call.args[1]["table"]: call.args[1]["privileges"]
            for call in connection.scalar.await_args_list
            if len(call.args) > 1 and "table" in call.args[1]
        }
        self.assertEqual(len(privileges), 5)
        self.assertTrue(all(table.startswith("user_owner.") for table in privileges))
        self.assertNotIn("SELECT", privileges["user_owner.identity_retirements"])
        self.assertIn("SELECT", privileges["user_owner.split_financial_delete_permissions"])

        engine, _ = self.engine(native_grant=True)
        with self.assertRaisesRegex(RuntimeError, "can execute native definer work"):
            await check_public_database(engine)


class SplitClosureAuthorityRoleTests(unittest.IsolatedAsyncioTestCase):
    @patch("user_service.closure_worker.check_authority_database", new_callable=AsyncMock)
    async def test_worker_requires_native_calls_and_refuses_direct_source_access(self, authority):
        connection = AsyncMock()
        connection.scalar.return_value = True

        @asynccontextmanager
        async def begin():
            yield connection

        engine = Mock(begin=begin)
        await check_split_worker_database(engine)
        authority.assert_awaited_once_with(engine)
        query, parameters = connection.scalar.await_args.args
        self.assertIn("has_any_column_privilege", str(query))
        self.assertIn("to_regprocedure", str(query))
        self.assertEqual(len(parameters["signatures"]), 11)
        self.assertNotIn("public.", str(parameters))
        self.assertIn("account_require_split_financial_coverage()", str(connection.execute.await_args.args[0]))

        connection.scalar.return_value = False
        with self.assertRaises(WorkerUnavailable):
            await check_split_worker_database(engine)

    @patch("user_service.closure_worker.shared_test_issuer", return_value=True)
    @patch("user_service.closure_worker.create_async_engine")
    def test_private_engine_sets_only_the_user_schema(self, create, _issuer):
        url = "postgresql+asyncpg://fixture:private@localhost/controlplane_test_v1"
        with patch.dict("os.environ", {"ACCOUNT_CLOSURE_WORKER_DATABASE_URL": url}):
            self.assertIs(closure_engine(), create.return_value)
        self.assertEqual(create.call_args.kwargs["connect_args"], {
            "server_settings": {"search_path": "user_owner, pg_temp"},
        })
        with patch.dict("os.environ", {"ACCOUNT_CLOSURE_WORKER_DATABASE_URL": url + "?role=owner"}):
            with self.assertRaises(WorkerUnavailable):
                closure_engine()

    @patch("user_service.closure_worker.shared_test_issuer", return_value=True)
    async def test_authority_requires_bound_database_and_restricted_role(self, _issuer):
        connection = AsyncMock()
        connection.scalar.return_value = True

        @asynccontextmanager
        async def begin():
            yield connection

        engine = Mock(url=Mock(database="controlplane_test_v1"), begin=begin)
        await check_authority_database(engine)
        self.assertIn("test_authority.require_test_database()", str(connection.execute.await_args.args[0]))
        sql = str(connection.scalar.await_args.args[0])
        self.assertIn("role.rolbypassrls", sql)
        self.assertIn("user_owner.account_lifecycles", sql)
        self.assertIn("pg_has_role(session_user", sql)

        connection.scalar.return_value = False
        with self.assertRaises(WorkerUnavailable):
            await check_authority_database(engine)
