"""Bind the configured FyberLabs owner using the site link verified by the private CI job."""
import argparse
import asyncio
import os
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from user_service._startup_contract import load
from user_service.database import create_runtime_engine
from user_service.startup_identity import reconcile


async def bind_site_owner(subject, mapping):
    config = load(Path(os.environ['STARTUP_IDENTITY_CONFIG_FILE']))
    engine = create_runtime_engine(os.environ['DATABASE_URL'])
    try:
        async with async_sessionmaker(engine).begin() as db:
            target = (await db.execute(text('SELECT current_database(), current_user, current_schema()'))).one()
            if tuple(target) != ('user', 'user_runtime', 'user_service'):
                raise ValueError('Expected the production User runtime database')
            result = await reconcile(db, config, verified_subject=subject, verified_mapping=mapping)
            if result['broker_subject'] != subject or result['mapping_sha256'] != mapping:
                raise ValueError('Verified site binding differs')
    finally:
        await engine.dispose()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('subject')
    parser.add_argument('mapping')
    args = parser.parse_args()
    try:
        asyncio.run(bind_site_owner(args.subject, args.mapping))
    except Exception:
        raise SystemExit('Verified site owner binding refused') from None
    print('Verified site owner bound: ' + args.subject)
