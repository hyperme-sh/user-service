from controlplane_db.session import normalize_database_url
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

# Infra declares two client connections per public User replica.
CLIENT_CONNECTION_LIMIT = 2


def create_runtime_engine(database_url: str) -> AsyncEngine:
    url = make_url(normalize_database_url(database_url))
    connect_args = {}
    if url.drivername == "postgresql+asyncpg":
        # Prepare unnamed statements within each transaction. PgBouncer can
        # assign a different PostgreSQL backend to the client on its next use.
        connect_args = {
            "prepared_statement_cache_size": 0,
            "statement_cache_size": 0,
            "prepared_statement_name_func": lambda: "",
        }
    return create_async_engine(
        url,
        pool_size=CLIENT_CONNECTION_LIMIT,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
