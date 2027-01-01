from __future__ import annotations
from pathlib import Path

import historical_db_fixture  # noqa: F401; verified private historical migrations

import os
import uuid
from collections import namedtuple
from typing import Any

import pytest
from sqlalchemy import create_engine, text

from api.core import config as api_config
from api.infrastructure.security import keycloak_jwt as kc_jwt
from auth_service.deps import get_current_tenant, get_current_user
from auth_service.schemas import AuthMeResponse
from spanopticon_tests.fixtures.postgres import (
    normalize_sync_sqlalchemy_url,
)
from testcontainers.community.postgres import PostgresContainer

Seed = namedtuple("Seed", ["ta", "tb", "ra", "rb"])


@pytest.fixture(autouse=True)
def _clear_keycloak_validator_cache() -> None:
    kc_jwt._validator_singleton.cache_clear()
    yield
    kc_jwt._validator_singleton.cache_clear()


@pytest.fixture(scope="session")
def require_docker() -> None:
    if os.environ.get("SKIP_TESTCONTAINERS", "").lower() in ("1", "true", "yes"):
        pytest.skip("SKIP_TESTCONTAINERS is set")
    try:
        import docker

        docker.from_env().ping()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Docker not available for testcontainers: {exc}")


@pytest.fixture(scope="session")
def keycloak_image(require_docker: None) -> str:
    """Refresh the owner image once and share the same local image across both issuers."""
    import docker

    client = docker.from_env()
    try:
        return client.images.pull("ghcr.io/hyperme-sh/controlplane-keycloak:latest").id
    finally:
        client.close()


@pytest.fixture(scope="session")
def postgres_container(require_docker: None):
    with PostgresContainer("postgres:17.12-alpine@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428") as pg:
        yield pg


@pytest.fixture(scope="session")
def postgres_sync_url(postgres_container: PostgresContainer) -> str:
    return normalize_sync_sqlalchemy_url(postgres_container.get_connection_url())


@pytest.fixture(scope="session")
def migrated_sync_url(postgres_sync_url: str) -> str:
    from controlplane_db.migrations import upgrade
    upgrade(postgres_sync_url, chains=["platform", "events"])
    # The current owner baseline has an outbox; the historical test projection
    # predates it. Provision the same contract in this disposable fixture only.
    from controlplane_events.outbox import OUTBOX_DDL
    engine = create_engine(postgres_sync_url)
    try:
        with engine.begin() as connection:
            if connection.execute(text("SELECT to_regclass('service_outbox')")).scalar_one() is None:
                connection.exec_driver_sql(OUTBOX_DDL)
    finally:
        engine.dispose()
    return postgres_sync_url


@pytest.fixture(scope="session")
def seed(migrated_sync_url: str) -> Seed:
    ta, tb = uuid.uuid4(), uuid.uuid4()
    ra, rb = uuid.uuid4(), uuid.uuid4()
    eng = create_engine(migrated_sync_url)
    with eng.begin() as cx:
        cx.execute(
            text("INSERT INTO tenants (id, name, is_active) VALUES (:id, :n, true)"),
            {"id": ta, "n": f"tenant-{ta.hex[:8]}"},
        )
        cx.execute(
            text("INSERT INTO tenants (id, name, is_active) VALUES (:id, :n, true)"),
            {"id": tb, "n": f"tenant-{tb.hex[:8]}"},
        )
        cx.execute(
            text(
                "INSERT INTO roles (id, tenant_id, name, permissions) "
                "VALUES (:id, :tid, 'member', '[]'::jsonb)"
            ),
            {"id": ra, "tid": ta},
        )
        cx.execute(
            text(
                "INSERT INTO roles (id, tenant_id, name, permissions) "
                "VALUES (:id, :tid, 'member', '[]'::jsonb)"
            ),
            {"id": rb, "tid": tb},
        )
        admin = uuid.uuid4()
        cx.execute(text("INSERT INTO roles (id, tenant_id, name, permissions) VALUES (:id, :tid, 'admin', '[]'::jsonb)"), {"id": admin, "tid": ta})
        cx.execute(text("INSERT INTO users (id, tenant_id, keycloak_sub, email, first_name, last_name, gender, is_active, role_id) VALUES (:id, :tid, :sub, 'actor@example.com', 'Actor', 'Admin', 'unspecified', true, :role)"), {"id": uuid.uuid4(), "tid": ta, "sub": "11111111-1111-1111-1111-111111111111", "role": admin})
    return Seed(ta, tb, ra, rb)


@pytest.fixture
def event_sink() -> list:
    return []


@pytest.fixture
def app(event_sink: list, migrated_sync_url: str, monkeypatch: pytest.MonkeyPatch):
    # normalize_database_url only rewrites bare postgresql:// → asyncpg
    db_url = migrated_sync_url
    if "+psycopg" in db_url:
        db_url = db_url.replace("postgresql+psycopg://", "postgresql://", 1)
    monkeypatch.setattr(api_config.settings, "database_url", db_url)
    monkeypatch.setattr(api_config.settings, "service_name", "user-service-test")

    from user_service.app import create_app

    return create_app(test_event_sink=event_sink)


@pytest.fixture
def auth_context(seed: Seed):
    """Default: actor in tenant A."""

    async def _user() -> AuthMeResponse:
        return AuthMeResponse(
            sub="11111111-1111-1111-1111-111111111111",
            email="actor@example.com",
            tenant_id=seed.ta,
            roles=["admin"],
            scopes=[],
        )

    async def _tenant() -> uuid.UUID:
        return seed.ta

    return _user, _tenant


@pytest.fixture
async def http_client(app, auth_context):
    _user, _tenant = auth_context
    app.dependency_overrides[get_current_user] = _user
    app.dependency_overrides[get_current_tenant] = _tenant
    import httpx
    from asgi_lifespan import LifespanManager

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_current_tenant, None)


@pytest.fixture
def tenant_headers(seed: Seed) -> dict[str, str]:
    return {
        "Authorization": "Bearer test-token",
        "X-Tenant-ID": str(seed.ta),
    }


@pytest.fixture(autouse=True)
def _published_payloads_follow_wire_contracts(monkeypatch):
    """Validate actual application publications without enabling a live transport."""
    from api.infrastructure.messaging.tenant_event_publisher import NoOpTenantEventPublisher
    from controlplane_events.contracts import validate_event_envelope
    from controlplane_events.envelope import ControlPlaneEventEnvelope
    original = NoOpTenantEventPublisher.publish
    async def checked(self, **kwargs):
        validate_event_envelope(ControlPlaneEventEnvelope(service='contract-test', **kwargs))
        return await original(self, **kwargs)
    monkeypatch.setattr(NoOpTenantEventPublisher, 'publish', checked)


@pytest.fixture(scope="session")
def closure_sync_url(migrated_sync_url):
    return migrated_sync_url


def _serve_activity(monkeypatch, engine):
    """Mirror Plane's scoped tenant decision for disposable authority fixtures."""
    async def activity(tenant):
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :id, true)"), {"id": str(tenant)})
            network = db.scalar(text("SELECT network_id FROM authority_tenants WHERE tenant_id=:id"), {"id": tenant})
            if not network:
                return False
            db.execute(text("SELECT set_config('app.current_network_id', :id, true)"), {"id": network})
            return db.scalar(text("""SELECT EXISTS (
                SELECT FROM tenants t JOIN authority_tenants a ON a.tenant_id=t.id
                JOIN authority_networks n ON n.id=a.network_id
                WHERE t.id=:id AND t.is_active AND n.enabled)"""), {"id": tenant})

    monkeypatch.setattr("user_service.plane_host_tenant.scoped_activity", activity)


@pytest.fixture
def empty_authority_owner(migrated_sync_url, monkeypatch):
    """A disposable nonprivileged User namespace, never the shared TEST database."""
    from importlib.resources import files
    from sqlalchemy.engine import make_url
    from controlplane_events.owner_schema import migrate
    from user_service.authority_migrate import install
    name='bootstrap_'+uuid.uuid4().hex;password=uuid.uuid4().hex
    root=create_engine(migrated_sync_url)
    with root.begin() as db:
        db.exec_driver_sql(f'CREATE ROLE "{name}" LOGIN PASSWORD \'{password}\' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE')
        db.exec_driver_sql(f'CREATE SCHEMA "{name}" AUTHORIZATION "{name}"')
        db.exec_driver_sql(f'ALTER ROLE "{name}" SET search_path TO "{name}",public')
    engine=create_engine(make_url(migrated_sync_url).set(username=name,password=password))
    migrate(engine,revision='0001_owner_schema',ddl=Path(__file__).parent.joinpath('fixtures/owner-schema.sql').read_text())
    _serve_activity(monkeypatch, engine)
    install(engine)
    _serve_memberships(monkeypatch, engine)
    try:yield engine
    finally:
        engine.dispose()
        with root.begin() as db:
            db.exec_driver_sql(f'DROP SCHEMA "{name}" CASCADE');db.exec_driver_sql(f'DROP ROLE "{name}"')
        root.dispose()


@pytest.fixture
def organization_plane(monkeypatch, migrated_sync_url, request):
    """Serve the private directory projection from the disposable fixture."""
    owner = "empty_authority_owner" in request.fixturenames
    engine = request.getfixturevalue("empty_authority_owner") if owner else create_engine(migrated_sync_url)

    _serve_organizations(monkeypatch, engine)
    try:
        yield
    finally:
        if not owner:
            engine.dispose()


@pytest.fixture
def serve_organizations(monkeypatch):
    return lambda engine: _serve_organizations(monkeypatch, engine)


def _serve_organizations(monkeypatch, engine):
    _serve_memberships(monkeypatch, engine)
    from fastapi import HTTPException
    from user_service import organization_directory
    _serve_activity(monkeypatch, engine)

    async def post(query, caller, **kwargs):
        assert kwargs["token_env_var"] == "PLANE_USER_ORG_DIRECTORY_TOKEN"
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
            if kwargs["operation"] == "organization-detail":
                row = db.execute(text("""
                    SELECT id, tenant_id, legal_name FROM organizations
                    WHERE tenant_id=:tenant_id AND id=:organization_id
                """), query).mappings().one_or_none()
                if row is None:
                    raise HTTPException(404, kwargs["errors"][404])
                return dict(row)
            if kwargs["operation"] == "member-organizations":
                member = db.scalar(text("""
                    SELECT id FROM users WHERE tenant_id=:tenant_id AND keycloak_sub=:subject
                      AND is_active AND deleted_at IS NULL
                """), query)
                if member is None:
                    return dict(query, profile_active=False, total=0, items=[])
                query = dict(query, profile_active=True)
                rows = db.execute(text("""
                    SELECT o.id,o.tenant_id,o.legal_name FROM organizations o
                    JOIN organization_memberships m ON m.organization_id=o.id AND m.tenant_id=o.tenant_id
                    WHERE o.tenant_id=:tenant_id AND m.enabled AND m.user_id=:member
                      AND lower(o.legal_name) LIKE lower(:term) ORDER BY o.legal_name,o.id
                """), dict(query, member=member, term="%" + (query["q"] or "") + "%")).mappings().all()
            else:
                assert kwargs["operation"] == "organization-search"
                rows = db.execute(text("""
                    SELECT id, tenant_id, legal_name FROM organizations
                    WHERE tenant_id=:tenant_id AND legal_name ILIKE :term ORDER BY legal_name, id
                """), dict(query, term="%" + (query["q"] or "").strip() + "%")).mappings().all()
            start = query["offset"]
            items = [dict(row) for row in rows[start:start + query["limit"]]]
            return dict(query, items=items, total=len(rows))

    from user_service import organization_links

    async def create(query, caller, **kwargs):
        assert kwargs["operation"] == "organization-create"
        assert kwargs["token_env_var"] == "PLANE_USER_ORG_CREATE_TOKEN"
        fields = dict(query, id=str(uuid.uuid4()))
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
            db.execute(text("""
                INSERT INTO organizations(id,tenant_id,legal_name) VALUES (:id,:tenant_id,:legal_name)
            """), fields)
        return fields

    monkeypatch.setattr(organization_links, "plane_post", create)
    monkeypatch.setattr(organization_directory, "plane_post", post)


@pytest.fixture
def serve_profile(monkeypatch):
    from user_service import tenant_directory

    def serve(engine):
        async def read(query, caller, **kwargs):
            assert kwargs["operation"] == "tenant-profiles"
            assert kwargs["token_env_var"] == "PLANE_USER_TENANT_DIRECTORY_TOKEN"
            active = []
            with engine.begin() as db:
                for tenant in query["tenant_ids"]:
                    db.execute(text("SELECT set_config('app.current_tenant_id', :id, true)"), {"id": tenant})
                    active.append(db.scalar(text("""
                        SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=:tenant AND keycloak_sub=:subject
                            AND is_active AND deleted_at IS NULL)
                    """), {"tenant": tenant, "subject": query["subject"]}))
            return dict(query, active=active)

        monkeypatch.setattr(tenant_directory, "plane_post", read)

    return serve


def _serve_memberships(monkeypatch, engine):
    """Project disposable fixture grants through the Plane client contract."""
    from user_service import organization_memberships as api

    async def post(query, caller, *, operation, token_env_var, **kwargs):
        params = dict(query)
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), params)
            if operation == "organization-membership/change":
                assert token_env_var == api.WRITE
                enabled = params["operation"] == "set"
                if enabled:
                    db.execute(text("""
                        INSERT INTO organization_memberships
                            (tenant_id,organization_id,user_id,role,can_purchase_leases,enabled)
                        VALUES (:tenant_id,:organization_id,:user_id,:role,:can_purchase_leases,true)
                        ON CONFLICT (tenant_id,organization_id,user_id) DO UPDATE SET
                            role=excluded.role,can_purchase_leases=excluded.can_purchase_leases,enabled=true
                    """), params)
                else:
                    db.execute(text("""
                        UPDATE organization_memberships SET enabled=false WHERE tenant_id=:tenant_id
                            AND user_id=:user_id AND organization_id=:organization_id
                    """), params)
                return dict(query, enabled=enabled)
            assert token_env_var == api.READ
            if operation == "organization-members":
                rows = db.execute(text("""
                    SELECT user_id, role, can_purchase_leases, enabled FROM organization_memberships
                    WHERE tenant_id=:tenant_id AND organization_id=:organization_id ORDER BY user_id
                """), params).mappings()
                return dict(query, items=[dict(row) for row in rows])
            assert operation == "organization-member"
            rows = db.execute(text("""
                SELECT m.organization_id,m.user_id,m.role,m.can_purchase_leases
                FROM organization_memberships m JOIN users u ON u.id=m.user_id AND u.tenant_id=m.tenant_id
                WHERE m.tenant_id=:tenant_id AND m.enabled AND u.keycloak_sub=:subject
                  AND u.is_active AND u.deleted_at IS NULL
                  AND (CAST(:organization_id AS uuid) IS NULL OR m.organization_id=:organization_id)
                ORDER BY m.organization_id
            """), params).mappings().all()
            if query.get("purchase_only"):
                ids = [str(row["organization_id"]) for row in rows if row["can_purchase_leases"]]
                return dict(query, organizations=ids[:2])
            member = dict(rows[0]) if rows else None
            if member:
                del member["organization_id"]
            return dict(query, member=member)

    monkeypatch.setattr(api, "plane_post", post)
