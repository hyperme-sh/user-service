import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from user_service._startup_contract import fingerprint
from user_service.startup_identity import person_plan, external_key, StartupConflict

ROOT = Path(__file__).resolve().parents[1]


class StartupIdentityTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((Path(__file__).parent/'startup-identity.json').read_text())
        self.person = {'id':'00000000-0000-4000-8000-000000000110', 'email':self.config['owner']['profile']['email'],
            'sso_provider_id':external_key(self.config), 'is_active':True, 'deleted_at':None}

    def test_new_person_and_identical_replay(self):
        self.assertIsNone(person_plan(self.config, None, []))
        binding = {'mapping_sha256':fingerprint(self.config),'user_id':self.person['id']}
        self.assertEqual(person_plan(self.config,binding,[self.person]),self.person)

    def test_email_never_selects_or_rebinds_person(self):
        for key,value in [('sso_provider_id','other'), ('is_active',False), ('deleted_at','retired'), ('keycloak_sub','s'*251)]:
            person=dict(self.person, **{key:value})
            with self.subTest(key=key),self.assertRaises(StartupConflict): person_plan(self.config,None,[person])
            self.assertEqual(person[key],value)

    def test_duplicate_or_missing_person_and_mapping_conflicts(self):
        with self.assertRaises(StartupConflict): person_plan(self.config,None,[self.person,self.person])
        binding={'mapping_sha256':fingerprint(self.config),'user_id':self.person['id']}
        with self.assertRaises(StartupConflict): person_plan(self.config,binding,[])
        binding['mapping_sha256']='0'*64
        with self.assertRaises(StartupConflict): person_plan(self.config,binding,[self.person])

    def test_wrong_config_is_rejected_before_person_plan(self):
        for field in ('entra_tenant_id','entra_account_id','sea_public_key'):
            config=dict(self.config);config[field]=''
            with self.subTest(field=field),self.assertRaises(ValueError): person_plan(config,None,[])

    def test_vendored_contract_matches_recorded_source_bytes(self):
        source=ROOT/'src/user_service'
        record=json.loads((source/'startup_contract_source.json').read_text())
        self.assertEqual(record['revision'],'3b91eea52844866158b2ac94d35acf684cecae45')
        self.assertEqual(hashlib.sha256((source/'_startup_contract.py').read_bytes()).hexdigest(),record['sha256'])

    def test_startup_endpoint_refuses_ordinary_and_disabled_callers(self):
        from user_service.startup_routes import authorize
        from fastapi import HTTPException
        from types import SimpleNamespace
        request=SimpleNamespace(headers={'authorization':'Bearer ordinary'})
        with patch.dict('os.environ',{'STARTUP_IDENTITY_ENABLED':'1','USER_STARTUP_TOKEN':'scoped'},clear=True):
            with self.assertRaises(HTTPException) as error: authorize(request,'USER_STARTUP_TOKEN')
            self.assertEqual(error.exception.status_code,401)
            request.headers['authorization']='Bearer scoped'
            authorize(request,'USER_STARTUP_TOKEN')
        with patch.dict('os.environ',{},clear=True):
            with self.assertRaises(HTTPException) as error: authorize(request,'USER_STARTUP_TOKEN')
            self.assertEqual(error.exception.status_code,503)


class SiteOwnerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from user_service._startup_contract import binding_fingerprint
        self.config = json.loads((Path(__file__).parent/'startup-identity.json').read_text())
        binding = self.config['binding']
        binding['organizations'] = {'fyberlabs': binding['organizations']['fyberlabs'] | {'roles': ['owner']}}
        binding['platform_admin'] = {'hyperme.sh': False, 'spanopticon': False}
        binding['keycloak_admin'] = {'realm': 'controlplane', 'enabled': False}
        binding['entra']['broker'] = 'microsoft-hyperme'
        self.config['owner'].update(network_id='hyperme.sh', broker={
            'issuer': 'https://auth.hyperme.sh/realms/controlplane', 'audience': 'controlplane-frontend'})
        self.config['binding_sha256'] = binding_fingerprint(binding)
        self.subject = '00000000-0000-4000-8000-000000000112'

    async def test_new_owner_stores_independently_verified_subject(self):
        from unittest.mock import AsyncMock, MagicMock
        from uuid import UUID
        from user_service.startup_identity import reconcile
        db = MagicMock()
        db.execute = AsyncMock(return_value=MagicMock())
        db.execute.return_value.mappings.return_value.all.return_value = []
        db.scalar = AsyncMock(return_value=None)
        with patch('user_service.startup_identity.prepare_scope', return_value=UUID(self.config['owner']['tenant_id'])), \
                patch('user_service.scoped_authority.scope', return_value=MagicMock()), \
                patch('user_service.startup_identity.one', side_effect=[None, None, None]):
            result = await reconcile(db, self.config, verified_subject=self.subject,
                                     verified_mapping=fingerprint(self.config))
        self.assertNotEqual(result['person_id'], self.subject)
        self.assertEqual(result['broker_subject'], self.subject)
        writes = [(str(c.args[0]), c.args[1]) for c in db.execute.await_args_list if 'INSERT INTO' in str(c.args[0])]
        user, = [params for sql, params in writes if 'INSERT INTO users ' in sql]
        binding, = [params for sql, params in writes if 'INSERT INTO startup_identity_bindings' in sql]
        self.assertEqual(user['verified'], binding['subject'])
        self.assertEqual(binding['subject'], self.subject)

    def test_first_portal_login_and_bound_replay_require_exact_subject(self):
        from user_service.startup_identity import require_site_owner, SITE_ISSUER
        require_site_owner(self.config, self.subject, fingerprint(self.config))
        with self.assertRaises(StartupConflict):
            require_site_owner(self.config, self.subject, '0' * 64)
        row = {'id': '00000000-0000-4000-8000-000000000110',
               'email': self.config['owner']['profile']['email'], 'is_active': True, 'deleted_at': None,
               'sso_provider_id': SITE_ISSUER, 'keycloak_sub': self.subject}
        self.assertEqual(person_plan(self.config, None, [row], verified_subject=self.subject), row)
        for conflict in ({'keycloak_sub': None}, {'keycloak_sub': row['id']}, {'is_active': False},
                         {'sso_provider_id': 'different-issuer'}):
            with self.subTest(conflict=conflict), self.assertRaises(StartupConflict):
                person_plan(self.config, None, [row | conflict], verified_subject=self.subject)
        row['sso_provider_id'] = external_key(self.config)
        binding = {'mapping_sha256': fingerprint(self.config), 'user_id': row['id']}
        self.assertEqual(person_plan(self.config, binding, [row], verified_subject=self.subject), row)


class ScopeConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def test_mixed_tenant_mapping_refused_before_database_access(self):
        from user_service.startup_identity import prepare_scope
        from user_service._startup_contract import binding_fingerprint
        config=json.loads((Path(__file__).parent/'startup-identity.json').read_text())
        config['binding']['organizations']['fyberlabs']['tenant_id']='00000000-0000-4000-8000-000000009999'
        config['binding_sha256']=binding_fingerprint(config['binding'])
        with self.assertRaises(StartupConflict):await prepare_scope(None,config)

    async def test_first_fyberlabs_owner_gets_only_its_matching_host_binding(self):
        from unittest.mock import AsyncMock, MagicMock
        from uuid import UUID

        from user_service._startup_contract import binding_fingerprint
        from user_service.startup_identity import reconcile

        config = json.loads((Path(__file__).parent / 'startup-identity.json').read_text())
        binding = config['binding']
        owner = binding['organizations']['fyberlabs']
        binding['organizations'] = {'fyberlabs': {**owner, 'roles': ['owner']}}
        binding['platform_admin'] = {'spanopticon': False, 'hyperme.sh': False}
        binding['keycloak_admin'] = {'realm': 'controlplane', 'enabled': False}
        config['owner']['broker'] = {'issuer': 'https://auth.hyperme.sh/realms/controlplane',
                                     'audience': 'controlplane-frontend'}
        config['owner']['network_id'] = 'hyperme.sh'
        config['binding_sha256'] = binding_fingerprint(binding)
        tenant = UUID(config['owner']['tenant_id'])
        db = MagicMock()
        db.execute = AsyncMock()
        db.execute.return_value = MagicMock()
        db.execute.return_value.mappings.return_value.all.return_value = []
        db.scalar = AsyncMock(return_value=None)
        with patch('user_service.startup_identity.prepare_scope', return_value=tenant), \
                patch('user_service.startup_identity.one', side_effect=[None, None, None]):
            result = await reconcile(db, config)
        inserts = [call.args for call in db.execute.await_args_list
                   if 'INSERT INTO authority_host_owners' in str(call.args[0])]
        self.assertEqual(len(inserts), 1)
        self.assertEqual(str(inserts[0][1]['org']), owner['organization_id'])
        self.assertEqual(str(inserts[0][1]['user']), result['person_id'])
        self.assertEqual([org['slug'] for org in result['organizations']], ['fyberlabs'])


class StoredSeaRefreshTests(unittest.TestCase):
    """A stored owner row whose only difference is the configured SEA key is accepted."""

    OTHER_SEA = 'CNmZBXuj0tlpJgBFxVuX8IkCWVmm9DTWUdIH0Z-5bp5P4Ohuvg5k-FuWqcdSld9h.joDx-lsbPO23v-jf_W26dLJ12HW8bMQ-kE5QXyVqtCVf_UPpTTniLWFQHnAKlA6A'

    def setUp(self):
        from user_service._startup_contract import binding_fingerprint
        self.binding_fingerprint = binding_fingerprint
        self.config = json.loads((Path(__file__).parent / 'startup-identity.json').read_text())
        self.person = {'id': '00000000-0000-4000-8000-000000000110',
                       'email': self.config['owner']['profile']['email'],
                       'sso_provider_id': external_key(self.config), 'is_active': True, 'deleted_at': None}
        self.stored = {'mapping_sha256': fingerprint(self.config),
                       'sea_public_key': self.config['binding']['sea_public_key'],
                       'user_id': self.person['id']}

    def reconfigured(self, mutate):
        config = copy.deepcopy(self.config)
        mutate(config)
        config['binding_sha256'] = self.binding_fingerprint(config['binding'])
        return config

    def with_sea(self, config):
        config = copy.deepcopy(config)
        config['binding']['sea_public_key'] = self.OTHER_SEA
        config['binding_sha256'] = self.binding_fingerprint(config['binding'])
        return config

    def test_sea_only_change_is_accepted_by_person_plan(self):
        from user_service.startup_identity import stored_mapping_matches
        config = self.with_sea(self.config)
        self.assertNotEqual(fingerprint(config), self.stored['mapping_sha256'])
        self.assertTrue(stored_mapping_matches(config, self.stored))
        self.assertEqual(person_plan(config, self.stored, [self.person]), self.person)

    def test_reconcile_historical_digest_only_for_the_same_owner(self):
        stored = dict(self.stored, sea_public_key='axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY.T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU',
                      mapping_sha256='312a4d54b511a1af403ad9fa65eb66819d1b3b725e5917830be346e54c05f206')
        self.assertEqual(person_plan(self.config, stored, [self.person]), self.person)
        changed = self.reconfigured(lambda c: c['owner']['profile'].update(email='other@example.invalid'))
        with self.assertRaisesRegex(StartupConflict, 'Configured startup mapping differs'):
            person_plan(changed, stored, [self.person])
        with self.assertRaises(ValueError):
            self.binding_fingerprint(dict(self.config['binding'], sea_public_key=stored['sea_public_key']))

    def test_same_envelope_rerun_is_unchanged(self):
        from user_service.startup_identity import stored_mapping_matches
        self.assertTrue(stored_mapping_matches(self.config, self.stored))
        self.assertEqual(person_plan(self.config, self.stored, [self.person]), self.person)

    def test_other_changes_are_still_refused(self):
        from user_service.startup_identity import stored_mapping_matches
        changes = {
            'entra': lambda c: c['binding']['entra'].__setitem__('object_id', '00000000-0000-4000-8000-000000009001'),
            'owner_email': lambda c: c['owner']['profile'].__setitem__('email', 'other-operator@example.invalid'),
            'organization': lambda c: c['binding']['organizations']['fyberlabs'].__setitem__(
                'organization_id', '00000000-0000-4000-8000-000000009002'),
        }
        for name, mutate in changes.items():
            for sea in (False, True):
                config = self.reconfigured(mutate)
                if sea:
                    config = self.with_sea(config)
                with self.subTest(change=name, sea_changed=sea):
                    self.assertFalse(stored_mapping_matches(config, self.stored))
                    with self.assertRaisesRegex(StartupConflict, 'Configured startup mapping differs'):
                        person_plan(config, self.stored, [self.person])

    def test_invalid_stored_sea_is_refused(self):
        from user_service.startup_identity import stored_mapping_matches
        stored = dict(self.stored, sea_public_key='not-a-sea-key')
        self.assertFalse(stored_mapping_matches(self.with_sea(self.config), stored))


class StoredSeaRefreshDatabaseTests(unittest.IsolatedAsyncioTestCase):
    OTHER_SEA = StoredSeaRefreshTests.OTHER_SEA

    def setUp(self):
        from user_service._startup_contract import binding_fingerprint
        self.binding_fingerprint = binding_fingerprint
        self.config = json.loads((Path(__file__).parent / 'startup-identity.json').read_text())
        self.person = {'id': '00000000-0000-4000-8000-000000000110',
                       'email': self.config['owner']['profile']['email'],
                       'sso_provider_id': external_key(self.config), 'is_active': True, 'deleted_at': None,
                       'keycloak_sub': 'existing-broker-subject'}

    def with_sea(self, config):
        config = copy.deepcopy(config)
        config['binding']['sea_public_key'] = self.OTHER_SEA
        config['binding_sha256'] = self.binding_fingerprint(config['binding'])
        return config

    def stored_row(self, config):
        from uuid import UUID
        return {'tenant_id': UUID(config['owner']['tenant_id']), 'user_id': UUID(self.person['id']),
                'mapping_sha256': fingerprint(config), 'sea_public_key': config['binding']['sea_public_key'],
                'broker_subject': self.person['keycloak_sub']}

    def database(self):
        from unittest.mock import AsyncMock, MagicMock
        db = MagicMock()
        db.execute = AsyncMock(return_value=MagicMock())
        db.execute.return_value.mappings.return_value.all.return_value = [dict(self.person, id=__import__('uuid').UUID(self.person['id']))]
        db.scalar = AsyncMock(return_value=None)
        return db

    @staticmethod
    def refreshes(db):
        return [call.args[1] for call in db.execute.await_args_list
                if 'UPDATE startup_identity_bindings' in str(call.args[0]) and 'sea_public_key' in str(call.args[0])]

    async def run_reconcile(self, config, stored):
        from uuid import UUID
        from user_service.startup_identity import reconcile
        db = self.database()
        organizations = []
        for slug, org in sorted(config['binding']['organizations'].items()):
            organizations.append({'id': UUID(org['organization_id']), 'legal_name': slug})
            organizations.append({'role': 'admin' if 'admin' in org['roles'] else 'member', 'enabled': True,
                                  'owner': 'owner' in org['roles']})
        with patch('user_service.startup_identity.prepare_scope', return_value=UUID(config['owner']['tenant_id'])), \
                patch('user_service.startup_identity.one', side_effect=[stored, *organizations]):
            result = await reconcile(db, config)
        return db, result

    async def test_reconcile_refreshes_stored_sea_and_mapping_in_place(self):
        config = self.with_sea(self.config)
        db, result = await self.run_reconcile(config, self.stored_row(self.config))
        refresh, = self.refreshes(db)
        self.assertEqual(refresh['sea'], self.OTHER_SEA)
        self.assertEqual(refresh['mapping'], fingerprint(config))
        self.assertEqual(result['mapping_sha256'], fingerprint(config))

    async def test_reconcile_same_envelope_does_not_write_binding(self):
        db, result = await self.run_reconcile(self.config, self.stored_row(self.config))
        self.assertEqual(self.refreshes(db), [])
        self.assertEqual(result['mapping_sha256'], fingerprint(self.config))

    async def test_bind_broker_refreshes_sea_only_difference(self):
        from uuid import UUID
        from unittest.mock import AsyncMock
        from user_service.startup_identity import bind_broker
        config = self.with_sea(self.config)
        db = self.database()
        stored = self.stored_row(self.config)
        with patch('user_service.startup_identity.prepare_scope', return_value=UUID(config['owner']['tenant_id'])), \
                patch('user_service.startup_identity.one', side_effect=[stored, {'keycloak_sub': self.person['keycloak_sub']}]):
            result = await bind_broker(db, config, self.person['keycloak_sub'])
        refresh, = self.refreshes(db)
        self.assertEqual(refresh['sea'], self.OTHER_SEA)
        self.assertEqual(refresh['mapping'], fingerprint(config))
        self.assertEqual(result['status'], 'bound')

    async def test_bind_broker_refuses_other_mapping_change(self):
        from uuid import UUID
        from user_service.startup_identity import bind_broker
        config = copy.deepcopy(self.config)
        config['owner']['profile']['email'] = 'other-operator@example.invalid'
        db = self.database()
        with patch('user_service.startup_identity.prepare_scope', return_value=UUID(config['owner']['tenant_id'])), \
                patch('user_service.startup_identity.one', side_effect=[self.stored_row(self.config)]):
            with self.assertRaisesRegex(StartupConflict, 'Reconciled person required before broker binding'):
                await bind_broker(db, config, self.person['keycloak_sub'])
        self.assertEqual(self.refreshes(db), [])
