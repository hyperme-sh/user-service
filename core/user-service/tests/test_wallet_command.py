"""Wallet command retries preserve a single owner mutation."""
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
import json
import pytest
from user_service.identity_wallet_bind import WalletBindingError, normalize_wallet_address
from user_service import wallet_command


class Session:
    def __init__(self):
        self.rows = {}
    @asynccontextmanager
    async def begin_nested(self):
        yield
    async def execute(self, sql, values):
        sql = str(sql)
        row = None
        if sql.startswith('SELECT payload_hash'):
            row = self.rows.get(values['id'])
        elif sql.startswith('INSERT'):
            self.rows[values['id']] = dict(payload_hash=values['hash'], result=json.loads(values['result']))
        return SimpleNamespace(mappings=lambda: SimpleNamespace(one_or_none=lambda: row))


@pytest.mark.asyncio
async def test_duplicate_delivery_and_conflicting_payload(monkeypatch):
    db = Session()
    bind = AsyncMock(return_value=SimpleNamespace(bound_at=datetime.now(UTC)))
    monkeypatch.setattr(wallet_command, 'upsert_wallet_binding', bind)
    args = dict(command_id=uuid.uuid4(), subject='subject', email='test@example.test', wallet_address='0x'+'11'*20)
    first = await wallet_command.apply(db, **args)
    assert await wallet_command.apply(db, **args) == first
    bind.assert_awaited_once()
    with pytest.raises(ValueError, match='another payload'):
        await wallet_command.apply(db, **(args | {'subject':'other'}))
    saved = json.dumps(list(db.rows.values()))
    assert 'test@example.test' not in saved and args['wallet_address'] not in saved


@pytest.mark.asyncio
async def test_rejected_command_remains_rejected(monkeypatch):
    db = Session()
    bind = AsyncMock(side_effect=WalletBindingError('taken'))
    monkeypatch.setattr(wallet_command, 'upsert_wallet_binding', bind)
    args = dict(command_id=uuid.uuid4(), subject='subject', email=None, wallet_address='0x'+'11'*20)
    assert (await wallet_command.apply(db, **args))['status'] == 'rejected'
    bind.side_effect = None
    assert (await wallet_command.apply(db, **args))['status'] == 'rejected'
    bind.assert_awaited_once()


@pytest.mark.asyncio
async def test_postgres_concurrent_delivery_and_rollback(authority, monkeypatch):
    import asyncio
    from sqlalchemy import text
    prepare_wallet_commands(authority.sync)
    args = dict(command_id=uuid.uuid4(), subject='concurrent', email=None, wallet_address='0x'+'22'*20)
    async def deliver():
        async with authority.maker() as db, db.begin():
            return await wallet_command.apply(db, **args)
    outcomes = await asyncio.gather(deliver(), deliver())
    assert outcomes[0] == outcomes[1]
    async with authority.maker() as db:
        assert await db.scalar(text("SELECT count(*) FROM user_wallet_bindings WHERE keycloak_sub='concurrent'")) == 1
    other = args | {'command_id': uuid.uuid4(), 'subject': 'rollback', 'wallet_address': '0x'+'33'*20}
    with pytest.raises(RuntimeError):
        async with authority.maker() as db, db.begin():
            await wallet_command.apply(db, **other)
            raise RuntimeError('rollback')
    async with authority.maker() as db:
        assert await db.scalar(text('SELECT count(*) FROM user_wallet_commands WHERE id=:id'), {'id':other['command_id']}) == 0
        assert await db.scalar(text("SELECT count(*) FROM user_wallet_bindings WHERE keycloak_sub='rollback'")) == 0


from test_scoped_authority import authority


def test_command_id_cannot_be_sent_to_unrelated_operations():
    from user_service.identity_api import Command
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        Command(command_id='not-a-uuid')


@pytest.mark.asyncio
@pytest.mark.parametrize('table,version', [(None,0),('user_wallet_commands',1)])
async def test_capability_is_advertised_only_after_schema_installation(table,version):
    from user_service.identity_api import wallet_command_contract
    @asynccontextmanager
    async def session():
        yield SimpleNamespace(scalar=AsyncMock(return_value=table))
    request=SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_maker=session)))
    assert await wallet_command_contract(request)=={'wallet_command_version':version}


@pytest.mark.asyncio
async def test_competing_address_decision_stays_rejected_after_address_is_freed(authority):
    import asyncio
    from sqlalchemy import text
    prepare_wallet_commands(authority.sync)
    address='0x'+'44'*20
    commands=[dict(command_id=uuid.uuid4(),subject='address-claim-'+str(i),email=None,wallet_address=address) for i in range(2)]
    async def deliver(command):
        async with authority.maker() as db, db.begin():
            return await wallet_command.apply(db,**command)
    results=await asyncio.gather(*(deliver(command) for command in commands))
    assert sorted(result['status'] for result in results)==['applied','rejected']
    loser=commands[next(i for i,result in enumerate(results) if result['status']=='rejected')]
    async with authority.maker() as db, db.begin():
        await db.execute(text('DELETE FROM user_wallet_bindings WHERE wallet_address=:address'),{'address':address})
    assert (await deliver(loser))['status']=='rejected'


def test_owner_normalizes_addresses_and_rejects_malformed_values():
    address = "0x52908400098527886e0f7030069857d2e4169ee7"
    assert normalize_wallet_address(address) == "0x52908400098527886E0F7030069857D2E4169EE7"
    with pytest.raises(WalletBindingError):
        normalize_wallet_address("not-an-address")


def test_wallet_commands_import_independently_of_auth_payout_code():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-I", "-c",
         "import sys; sys.modules['auth_service.siwe'] = None; import user_service.wallet_command"],
        capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stderr


def prepare_wallet_commands(engine):
    """Test fixture for Plane migration 0078 while User still writes locally."""
    with engine.begin() as db:
        db.exec_driver_sql("""CREATE TABLE IF NOT EXISTS user_wallet_commands (
    id uuid PRIMARY KEY,
    payload_hash char(64) NOT NULL,
    result jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
)""")
