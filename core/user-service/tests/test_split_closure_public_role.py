"""Public User startup checks private split-schema privileges."""

import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, Mock, patch

from user_service.closure_public_database import check_public_database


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
