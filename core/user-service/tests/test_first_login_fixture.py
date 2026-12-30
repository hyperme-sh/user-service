"""Owner-supported reversible fixture, using real FORCE-RLS PostgreSQL."""
import json
import uuid
from types import SimpleNamespace
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from test_fixture_bootstrap import bootstrap, DATA, BINDINGS, MANIFEST, ISSUER
from historical_fixtures.first_login_fixture import fixture


def invoke(owner, journal, action, manifest=DATA):
    return fixture(owner, manifest, BINDINGS, journal, action,
                   generation=MANIFEST['generation'], issuer=ISSUER)


def actor():
    return next(a for a in MANIFEST['accounts'] if a['key'] == 'unassociated')


def profile(owner):
    tenant = next(t['id'] for t in MANIFEST['tenants'] if t['key'] == 'active')
    with owner.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': tenant})
        return db.scalar(text('SELECT to_jsonb(u) FROM users u WHERE keycloak_sub=:s'), {'s': actor()['id']})


async def test_normal_login_after_prepare_and_exact_idempotent_restoration(empty_authority_owner, tmp_path, monkeypatch):
    from user_service.scope_adapter import establish_login_tenant
    owner = empty_authority_owner
    bootstrap(owner)
    journal = tmp_path / 'original.json'
    assert invoke(owner, journal, 'verify-baseline') == {'profile_state':'baseline', 'changed':False}
    assert invoke(owner, journal, 'prepare') == {'restored': False, 'changed': True}
    assert profile(owner) is None
    with pytest.raises(ValueError, match='requires restoration'):
        invoke(owner, journal, 'verify-baseline')
    assert invoke(owner, journal, 'inspect')['profile_state'] == 'absent'
    assert journal.stat().st_mode & 0o777 == 0o600
    tenant = next(t['id'] for t in MANIFEST['tenants'] if t['key'] == 'active')
    monkeypatch.setenv('USER_SCOPED_AUTHORITY_REQUIRED', '1')
    monkeypatch.setenv('USER_LOGIN_TENANT_ID', tenant)
    monkeypatch.setenv('KEYCLOAK_ISSUER', ISSUER)
    monkeypatch.setenv('USER_LOGIN_CLIENT_ID', 'portal')
    engine = create_async_engine(owner.url.set(drivername='postgresql+asyncpg'))
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_maker=async_sessionmaker(engine))))
    claims = dict(iss=ISSUER, azp='portal', sub=actor()['id'], email=actor()['email'], email_verified=True)
    try:
        assert (await establish_login_tenant(request, claims)).status_code == 204
        created = profile(owner)
        assert invoke(owner, journal, 'inspect')['profile_state'] == 'created-roleless'
        assert created['role_id'] is None and created['sso_provider_id'] == ISSUER
        assert (await establish_login_tenant(request, claims)).status_code == 204
        assert profile(owner) == created
    finally:
        await engine.dispose()
    assert invoke(owner, journal, 'restore') == {'restored': True, 'changed': True}
    assert invoke(owner, journal, 'inspect')['profile_state'] == 'baseline'
    original = json.loads(journal.read_text())['users']
    assert profile(owner) == next(r for r in original if r['tenant_id'])
    assert invoke(owner, journal, 'restore') == {'restored': True, 'changed': False}
    with pytest.raises(ValueError, match='requires restoration'):
        invoke(owner, journal, 'prepare')


def test_aborted_prepare_and_empty_profile_restore(empty_authority_owner, tmp_path):
    owner = empty_authority_owner
    bootstrap(owner)
    journal = tmp_path / 'original.json'
    invoke(owner, journal, 'prepare')
    assert invoke(owner, journal, 'restore')['restored'] is True
    # Durable intent written before a database commit is safe to restore again.
    assert invoke(owner, journal, 'restore')['changed'] is False


def test_dependent_owner_state_refuses_without_writing_journal(empty_authority_owner, tmp_path):
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    tenant = before['tenant_id']
    with owner.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': tenant})
        group = db.scalar(text("SELECT id FROM groups WHERE name='renter'"))
        db.execute(text('INSERT INTO user_group_memberships(id,user_id,group_id,tenant_id) VALUES(:id,CAST(:u AS uuid),:g,CAST(:t AS uuid))'),
                   {'id':uuid.uuid4(), 'u': before['id'], 'g': group, 't': tenant})
    journal = tmp_path / 'original.json'
    with pytest.raises(ValueError, match='dependent owner state'):
        invoke(owner, journal, 'prepare')
    assert not journal.exists() and profile(owner) == before


@pytest.mark.parametrize('change', ['wrong-actor', 'wrong-seed', 'public-directory'])
def test_invalid_fixture_refused(empty_authority_owner, tmp_path, change):
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    manifest = json.loads(DATA)
    if change == 'wrong-actor':
        next(a for a in manifest['accounts'] if a['key'] == 'unassociated')['host_owner'] = True
    if change == 'wrong-seed':
        manifest['accounts'][0]['email'] = 'different@example.invalid'
    if change == 'public-directory':
        tmp_path.chmod(0o755)
    with pytest.raises(ValueError):
        invoke(owner, tmp_path / 'original.json', 'prepare', json.dumps(manifest).encode())
    assert profile(owner) == before


def test_crash_after_journal_write_rolls_back_and_can_restore(empty_authority_owner, tmp_path, monkeypatch):
    import historical_fixtures.first_login_fixture as module
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    original = module.write_new
    def interrupted(path, value):
        original(path, value)
        raise OSError('simulated interruption after fsync')
    monkeypatch.setattr(module, 'write_new', interrupted)
    journal = tmp_path / 'original.json'
    with pytest.raises(OSError, match='interruption'):
        invoke(owner, journal, 'prepare')
    assert journal.exists() and profile(owner) == before
    assert invoke(owner, journal, 'restore') == {'restored': True, 'changed': False}


def test_wrong_journal_and_missing_original_never_reconstruct_seed(empty_authority_owner, tmp_path):
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    journal = tmp_path / 'original.json'
    with pytest.raises(ValueError, match='Original private journal'):
        invoke(owner, journal, 'restore')
    journal.write_text(json.dumps({'binding': {'generation': 'wrong'}}))
    journal.chmod(0o600)
    with pytest.raises(ValueError, match='different fixture'):
        invoke(owner, journal, 'restore')
    assert profile(owner) == before


def test_undeclared_tenant_cascade_cannot_delete_hidden_membership(empty_authority_owner, tmp_path):
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    extra, group, membership = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with owner.begin() as db:
        db.execute(text("INSERT INTO tenants(id,name,is_active) VALUES(:id,'undeclared isolation regression',true)"), {'id': extra})
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': str(extra)})
        role=uuid.uuid4()
        db.execute(text("INSERT INTO roles(id,tenant_id,name,permissions) VALUES(:id,:t,'foreign','[]'::jsonb)"), {'id':role,'t':extra})
        db.execute(text("INSERT INTO groups(id,tenant_id,name,role_id) VALUES(:id,:t,'foreign',:role)"), {'id':group, 't':extra, 'role':role})
        db.execute(text('INSERT INTO user_group_memberships(id,user_id,group_id,tenant_id) VALUES(:id,CAST(:u AS uuid),:g,:t)'),
                   {'id':membership, 'u':before['id'], 'g':group, 't':extra})
    journal = tmp_path / 'original.json'
    with pytest.raises(ValueError, match='Installed tenant inventory differs'):
        invoke(owner, journal, 'prepare')
    assert not journal.exists() and profile(owner) == before
    with owner.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t':str(extra)})
        assert db.scalar(text('SELECT count(*) FROM user_group_memberships WHERE id=:id'), {'id':membership}) == 1


def test_interrupted_journal_publication_leaves_no_invalid_recovery_record(empty_authority_owner, tmp_path, monkeypatch):
    import historical_fixtures.first_login_fixture as module
    owner = empty_authority_owner
    bootstrap(owner)
    before = profile(owner)
    journal = tmp_path / 'original.json'
    def interrupted(*args, **kwargs):
        raise OSError('simulated interruption before atomic publication')
    with monkeypatch.context() as isolated:
        isolated.setattr(module.os, 'link', interrupted)
        with pytest.raises(OSError, match='interruption'):
            invoke(owner, journal, 'prepare')
    assert not journal.exists() and list(tmp_path.iterdir()) == []
    assert profile(owner) == before
    assert invoke(owner, journal, 'verify-baseline') == {'profile_state':'baseline', 'changed':False}


async def test_deactivated_tenant_profile_restored_in_place(empty_authority_owner, tmp_path):
    owner = empty_authority_owner
    bootstrap(owner)
    journal = tmp_path / 'original.json'
    original = profile(owner)
    assert invoke(owner, journal, 'prepare-deactivation') == {'profile_state': 'baseline', 'changed': False}
    assert profile(owner) == original
    from user_service.infrastructure.persistence.repos import SqlUserRepository
    engine = create_async_engine(owner.url.set(drivername='postgresql+asyncpg'))
    try:
        async with async_sessionmaker(engine).begin() as session:
            await session.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': original['tenant_id']})
            repo = SqlUserRepository(session)
            ids = uuid.UUID(original['tenant_id']), uuid.UUID(original['id'])
            assert await repo.soft_delete(*ids)
            assert not await repo.soft_delete(*ids)
    finally:
        await engine.dispose()
    assert invoke(owner, journal, 'inspect')['profile_state'] == 'deactivated'
    with owner.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': original['tenant_id']})
        db.execute(text("UPDATE users SET first_name='unexpected' WHERE id=CAST(:id AS uuid)"), {'id': original['id']})
    with pytest.raises(ValueError, match='Unexpected deactivation state'):
        invoke(owner, journal, 'restore')
    with owner.begin() as db:
        db.execute(text("SELECT set_config('app.current_tenant_id',:t,true)"), {'t': original['tenant_id']})
        db.execute(text("UPDATE users SET first_name=:name WHERE id=CAST(:id AS uuid)"), {'id': original['id'], 'name': original['first_name']})
    assert invoke(owner, journal, 'restore') == {'restored': True, 'changed': True}
    assert profile(owner) == original
    assert invoke(owner, journal, 'restore') == {'restored': True, 'changed': False}


def test_journal_stays_in_the_open_private_directory(tmp_path):
    from historical_fixtures.first_login_fixture import open_journal_directory, read_private, write_new

    directory = tmp_path / 'private'
    directory.mkdir(mode=0o700)
    moved = tmp_path / 'original-directory'
    with open_journal_directory(directory / 'journal.json') as journal:
        directory.rename(moved)
        directory.mkdir(mode=0o700)
        write_new(journal, {'binding': 'owned'})
        assert read_private(journal) == {'binding': 'owned'}

    assert (moved / 'journal.json').is_file()
    assert not (directory / 'journal.json').exists()


def test_existing_journal_is_preserved(tmp_path):
    from historical_fixtures.first_login_fixture import open_journal_directory, read_private, write_new

    with open_journal_directory(tmp_path / 'journal.json') as journal:
        write_new(journal, {'binding': 'original'})
        with pytest.raises(FileExistsError):
            write_new(journal, {'binding': 'duplicate'})
        assert read_private(journal) == {'binding': 'original'}
    assert [path.name for path in tmp_path.iterdir()] == ['journal.json']
