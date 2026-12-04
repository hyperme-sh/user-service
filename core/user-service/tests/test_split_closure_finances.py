"""The split TEST worker uses only bounded native owner operations."""

import unittest
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock, call, patch
from uuid import UUID

from user_service.split_closure_finances import erase_connect_access, erase_expired, lock_scope, source_free


class SplitClosureFinancesTests(unittest.IsolatedAsyncioTestCase):
    async def test_connect_erasure_keeps_pending_work_and_enforces_the_batch_size(self):
        session = AsyncMock()
        rows = session.execute.return_value = Mock()
        rows.one.return_value = (2, True)
        scope = {"tenant": UUID(int=1), "limit": 2}
        self.assertFalse(await erase_connect_access(session, scope))
        rows.one.return_value = (0, False)
        self.assertTrue(await erase_connect_access(session, scope))
        rows.one.return_value = (3, False)
        with self.assertRaises(ValueError):
            await erase_connect_access(session, scope)

    async def test_split_worker_reconciles_every_scope_before_removing_profiles(self):
        from user_service.closure_worker import ClosureWorker

        tenant = UUID(int=1)
        work = Mock(state="closed", subject="renter", effects={"identity": {"disabled": True}})
        jobs = AsyncMock()
        jobs.start_erasure.return_value = work
        jobs.completed_tenants = Mock(return_value=[tenant])
        jobs.profiles_erased.return_value = work
        jobs.scope_view.return_value = {"effects": {"hypermesh": {"model_ids": []}}}
        jobs.effect.return_value = work
        identity = AsyncMock()
        owners = AsyncMock()
        owners.purge_models.return_value = {"complete": True, "revisions": 0}
        worker = ClosureWorker(jobs, identity, owners, split_test=True)

        jobs.reconcile_split_financial_scope.side_effect = [False, True]
        await worker._dispatch(work)
        self.assertEqual([call.args[1] for call in jobs.reconcile_split_financial_scope.await_args_list], [None, tenant])
        jobs.purge_profile.assert_not_awaited()
        identity.delete.assert_not_awaited()
        jobs.release.assert_awaited_once_with(work, error="owner_unavailable")

        jobs.reset_mock()
        jobs.reconcile_split_financial_scope.side_effect = [True, True]
        with patch("user_service.verification_erasure.erase_verification", return_value={"not_configured": True}):
            await worker._dispatch(work)
        self.assertEqual(jobs.purge_profile.await_args_list, [
            call(work, split_test=True), call(work, tenant, split_test=True),
        ])
        jobs.profiles_erased.assert_awaited_once_with(work)
        owners.purge_keys.assert_awaited_once_with(work, tenant)
        owners.purge_models.assert_awaited_once_with(work, tenant, after=None)
        identity.delete.assert_awaited_once_with("renter", disable_receipt=True)
        jobs.finish_source_free.assert_not_awaited()
        jobs.erase_payment_access.assert_not_awaited()
        jobs.erase_host_associations.assert_not_awaited()
        self.assertEqual(jobs.effect.await_args_list, [
            call(work, "identity_erasure", {"complete": True}), call(work, "personal_owners_erased", True),
        ])
        jobs.test_data_enabled.assert_not_awaited()
        jobs.release.assert_awaited_once_with(work, error="deadline_pending")

    async def test_finalization_retains_denial_keys_and_requires_current_owner_zero(self):
        from user_service.closure_jobs import ClosureJobs, ClosureWork

        tenant, key, lease = UUID(int=1), str(UUID(int=2)), str(UUID(int=4))
        now = datetime.now(UTC)
        effects = {
            "scope_discovery": True, "scope_tenants": [str(tenant)], "personal_owners_erased": True,
            "identity_erasure": {"complete": True}, "platform_profile": {"user_ids": []},
        }
        work = ClosureWork("renter", UUID(int=3), "deleting", now, effects)
        root = Mock(subject=work.subject, closed_at=now, profile_deleted_at=now, financial_epoch=0,
                    state="deleting", effects=effects)
        scope = Mock(effects={
            "profile_inventory_complete": True, "profile_erasure": {"complete": True},
            "api_keys": {"keys": [{"id": key, "fingerprint": "fp", "personal": "remove"}]},
            "hypermesh": {"lease_ids": [lease], "tickets_revoked": True, "new_selling_disabled": True},
            "gateway_roster": ["remove"],
        })
        session = AsyncMock()
        store = ClosureJobs(None)
        store.owned = AsyncMock(return_value=root)
        store._database_now = AsyncMock(return_value=now)

        @asynccontextmanager
        async def transaction():
            yield session

        store.transaction = transaction
        with (patch("user_service.split_closure_finances.lock_scope"),
              patch("user_service.split_closure_finances.erase_personal_links", return_value=True),
              patch("user_service.split_closure_finances.source_free", side_effect=[True, False])):
            session.get.return_value = root
            self.assertFalse(await store.finish_split_source_free(work))
        self.assertEqual(root.state, "deleting")
        session.flush.assert_not_awaited()

        with (patch("user_service.split_closure_finances.lock_scope"),
              patch("user_service.split_closure_finances.erase_personal_links", return_value=True),
              patch("user_service.split_closure_finances.source_free", return_value=True)):
            session.get.side_effect = [root, scope]
            self.assertTrue(await store.finish_split_source_free(work))
        self.assertEqual(root.state, "deleted")
        self.assertEqual(root.financial_deleted_at, now)
        self.assertIsNone(root.claim_id)
        self.assertEqual(scope.effects["api_keys"], {"keys": [{"id": key, "fingerprint": "fp"}]})
        self.assertEqual(scope.effects["hypermesh"], {
            "lease_ids": [lease], "tickets_revoked": True, "new_selling_disabled": True,
        })
        self.assertNotIn("gateway_roster", scope.effects)

    async def test_split_profile_preserves_aliases_if_any_original_scope_has_sources(self):
        from user_service.closure_jobs import ClosureJobs

        tenant, other = UUID(int=1), UUID(int=2)
        closed_at = datetime.now(UTC)
        session = AsyncMock()
        session.get.return_value = Mock(
            subject="renter", closed_at=closed_at, state="deleting", financial_epoch=2,
            effects={"scope_discovery": True, "scope_tenants": [str(tenant), str(other)]},
        )
        work = Mock(subject="renter", closed_at=closed_at)
        store = ClosureJobs(None)

        @asynccontextmanager
        async def transaction(selected_tenant):
            self.assertEqual(selected_tenant, tenant)
            yield session

        store.transaction = transaction
        with patch("user_service.split_closure_finances.source_free", side_effect=[True, True, False]) as scan:
            with self.assertRaisesRegex(ValueError, "sources prevent profile erasure"):
                await store.purge_profile(work, tenant, split_test=True)
        self.assertEqual([call.args[1]["tenant"] for call in scan.await_args_list], [None, tenant, other])
        self.assertEqual(session.execute.await_count, 1)

    async def test_store_must_own_the_claim_before_native_erasure(self):
        from user_service.closure_jobs import ClosureClaimLost, ClosureJobs

        session = AsyncMock()
        session.get.return_value = Mock(
            subject="renter", closed_at=datetime.now(UTC), state="deleting", financial_epoch=2,
        )
        work = Mock(subject="renter", closed_at=session.get.return_value.closed_at)
        store = ClosureJobs(None)

        @asynccontextmanager
        async def transaction(tenant):
            self.assertIsNone(tenant)
            yield session

        store.transaction = transaction
        store.owned = AsyncMock(side_effect=ClosureClaimLost("claim was replaced"))
        with self.assertRaises(ClosureClaimLost):
            await store.reconcile_split_financial_scope(work, None)
        session.scalar.assert_not_awaited()
        self.assertIn("user_owner", str(session.execute.await_args_list[0].args[0]))
        self.assertIn("discover_billing_closure_sources", str(session.execute.await_args_list[1].args[0]))

    async def test_takes_native_coordinator_locks_with_existing_worker_grant(self):
        session = AsyncMock()
        scope = {"tenant": None, "subject": "renter", "closed_at": object(), "epoch": 2, "limit": 100}
        await lock_scope(session, scope)
        call = session.execute.await_args
        self.assertIn("payment_owner.discover_billing_closure_sources", str(call.args[0]))
        self.assertIs(call.args[1], scope)

    async def test_checks_platform_and_tenant_owners_with_same_scope(self):
        session = AsyncMock()
        session.execute.return_value = Mock(one=Mock(return_value=(0, False, False)))
        scope = {"tenant": None, "subject": "renter", "closed_at": object(), "epoch": 2, "limit": 100}
        self.assertTrue(await source_free(session, scope))
        self.assertEqual(session.execute.await_count, 2)
        self.assertTrue(all("payment_owner." in str(call.args[0]) for call in session.execute.await_args_list))
        session.reset_mock()

        scope = {**scope, "tenant": UUID(int=1)}
        self.assertTrue(await source_free(session, scope))
        calls = session.execute.await_args_list
        self.assertEqual(len(calls), 6)
        self.assertEqual(sum("plane_owner." in str(call.args[0]) for call in calls), 3)
        self.assertTrue(all(call.args[1] == scope for call in calls))

    async def test_matches_and_ambiguous_or_truncated_results_stop_completion(self):
        for result in ((1, False, False), (0, True, False), (100, False, True)):
            with self.subTest(result=result):
                session = AsyncMock()
                session.execute.return_value = Mock(one=Mock(return_value=result))
                self.assertFalse(await source_free(session, {"tenant": None}))
                self.assertEqual(session.execute.await_count, 1)

    async def test_uses_only_the_owner_expiry_call_for_the_scope(self):
        session = AsyncMock()
        session.scalar.return_value = 1
        self.assertEqual(await erase_expired(session, {"tenant": None}), 1)
        self.assertIn("payment_owner.erase_test_expired_payer_risk", str(session.scalar.await_args.args[0]))
        self.assertEqual(await erase_expired(session, {"tenant": UUID(int=1)}), 1)
        self.assertIn("plane_owner.erase_test_expired_callback_claims", str(session.scalar.await_args.args[0]))
        session.scalar.return_value = 2
        with self.assertRaisesRegex(ValueError, "Invalid native split financial erasure count"):
            await erase_expired(session, {"tenant": None})
