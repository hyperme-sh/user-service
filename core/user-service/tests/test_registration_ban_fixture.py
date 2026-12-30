"""The isolated User facts consumed by Plane's registration ban check."""

from types import SimpleNamespace
import uuid

from fastapi import FastAPI
import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from test_fixture_bootstrap import MANIFEST, bootstrap
from historical_fixtures import registration_ban_fixture as setup_ban
from user_service import registration_ban_fixture as fixture
from user_service.host_authority import router as facts
from user_service.identity_api import router as identity
from user_service.scope_adapter import router as scope_facts

AUTHORITY = "/api/v1/internal/host-authority"
CONTEXT = {"tenant_id": str(fixture.TENANT)}
OTHER_TENANT = next(t["id"] for t in MANIFEST["tenants"] if t["key"] == "isolation")
POSITIVE = next(a["id"] for a in MANIFEST["accounts"] if a["key"] == "host-owner")
SHARED_GROUP = fixture.identifier(fixture.GENERATION, "group", fixture.TENANT, "host")
OBSERVED = dict(issuer=fixture.ISSUER, subject=fixture.SUBJECT, email=fixture.EMAIL, enabled=True)


@pytest.fixture
def sealed_owner(empty_authority_owner, monkeypatch):
    engine = empty_authority_owner
    seed = bootstrap(engine)
    activation = {
        **CONTEXT, "purpose": fixture.PURPOSE, "manifest_sha256": seed["manifest_sha256"],
        "subjects_sha256": seed["subjects_sha256"],
    }
    monkeypatch.setenv(fixture.FLAG, "1")
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("KEYCLOAK_ISSUER", fixture.ISSUER)
    monkeypatch.setenv("USER_TEST_FIXTURE_GENERATION", fixture.GENERATION)
    monkeypatch.setenv("USER_TEST_FIXTURE_SHA256", seed["manifest_sha256"])
    with pytest.raises(ValueError, match="Nonprivileged TEST User schema owner required"):
        setup_ban.provision(engine, activation, OBSERVED)
    # The disposable test fixture deliberately uses an independent database/schema name.
    monkeypatch.setattr(setup_ban, "require_test_owner", lambda db: None)
    return engine, activation


@pytest.fixture
async def installed(sealed_owner, monkeypatch, tmp_path):
    engine, activation = sealed_owner
    result = setup_ban.provision(engine, activation, OBSERVED)
    assert setup_ban.provision(engine, activation, OBSERVED) == result
    with engine.begin() as db:
        setup_ban.seed_scope(db, fixture.TENANT)
        assert db.execute(text("""
            SELECT id,lifted_at FROM operator_bans WHERE subject_id=:group
        """), fixture.BINDINGS).all() == [(fixture.BAN, None)]
        assert db.scalar(text("SELECT count(*) FROM operator_audit WHERE id=:audit"), fixture.BINDINGS) == 1

    purpose_key = uuid.uuid4().hex + uuid.uuid4().hex
    identity_key = uuid.uuid4().hex
    key = tmp_path / "purpose-token"
    key.write_text(purpose_key)
    monkeypatch.setenv("HOST_IDENTITY_OWNER_TOKEN_FILE", str(key))
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", identity_key)
    monkeypatch.setenv("AUTH_SCOPE_AUTHORITY_TOKEN", identity_key)
    async_engine = create_async_engine(engine.url.set(drivername="postgresql+asyncpg"))
    app = FastAPI()
    app.state.session_maker = async_sessionmaker(async_engine)
    for router in (facts, identity, scope_facts):
        app.include_router(router, prefix="/api/v1")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="https://owner.invalid"
        ) as client:
            yield SimpleNamespace(
                engine=engine, activation=activation, client=client,
                purpose_key=purpose_key, identity_key=identity_key,
            )
    finally:
        await async_engine.dispose()


async def fact(app, operation, fields, *, tenant=CONTEXT["tenant_id"], header=None, key=None):
    headers = {"X-Tenant-ID": header or tenant, "Authorization": f"Bearer {key or app.purpose_key}"}
    request_id = str(uuid.uuid4())
    response = await app.client.post(AUTHORITY, headers=headers, json={
        "operation": operation, "request_id": request_id, "tenant_id": tenant, **fields,
    })
    if response.status_code == 200:
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["request_id"] == request_id
        assert response.json()["tenant_id"] == tenant
        assert response.json()["operation"] == operation
    return response


async def command(app, operation, subject=fixture.SUBJECT, tenant=CONTEXT["tenant_id"]):
    response = await app.client.post(
        f"/api/v1/internal/identity/{operation}", headers={"Authorization": f"Bearer {app.identity_key}"},
        json={"subject": subject, "tenant_id": tenant},
    )
    assert response.status_code == 200
    return response.json()


async def test_fixture_member_resolves_to_only_the_permanently_banned_group(installed, monkeypatch):
    app = installed

    async def tenant_status(query, caller, **options):
        assert query["tenant_id"] == str(fixture.TENANT) and query["scoped"] is True
        assert options["operation"] == "host-tenant"
        assert caller == "Bearer " + app.purpose_key
        with app.engine.begin() as db:
            setup_ban.seed_scope(db, fixture.TENANT, fixture.NETWORK)
            active = db.scalar(text("""
                SELECT t.is_active AND n.enabled FROM tenants t
                JOIN authority_tenants a ON a.tenant_id=t.id
                JOIN authority_networks n ON n.id=a.network_id WHERE t.id=:tenant
            """), {"tenant": fixture.TENANT})
        return dict(query, active=active)

    monkeypatch.setattr("user_service.host_authority.plane_post", tenant_status)
    assert (await fact(app, "tenant-active", {})).json()["active"] is True
    assert await command(app, "host-setup") == {"user_id": str(fixture.MEMBER)}
    assert await command(app, "host-scope") == {
        "user_id": str(fixture.MEMBER), "organization_id": str(fixture.ORG),
    }
    org = await app.client.post(AUTHORITY + "/organization",
        headers={"Authorization": f"Bearer {app.purpose_key}", "X-Tenant-ID": str(fixture.TENANT)},
        json={**CONTEXT, "subject": fixture.SUBJECT, "request_id": str(uuid.uuid4())})
    assert org.status_code == 200
    assert org.json()["organization_id"] == str(fixture.ORG)
    member = (await fact(app, "member", {"subject": fixture.SUBJECT})).json()["member"]
    assert member == {
        "id": str(fixture.MEMBER), "email": fixture.EMAIL, "keycloak_sub": fixture.SUBJECT,
        "is_active": True, "host_group": True, "group_ids": [str(fixture.GROUP)],
    }
    # Plane #396 uses both user IDs and the member's exact group inventory.
    users = [member["id"], member["keycloak_sub"]]
    assert (await fact(app, "bans", {"users": users, "groups": member["group_ids"]})).json()["banned"] is True
    assert (await fact(app, "bans", {"users": users})).json()["banned"] is False
    assert await command(app, "session-member") is None
    ordinary = await app.client.post("/api/v1/internal/organization-authority/check",
        headers={"Authorization": f"Bearer {app.identity_key}"},
        json={**CONTEXT, "subject": fixture.SUBJECT, "organization_id": str(fixture.ORG), "capability": "member"})
    assert ordinary.status_code == 200 and ordinary.json() is None


async def test_fixture_scope_and_ordinary_host_bans_are_independent(installed):
    app = installed
    denied = {"groups": [str(fixture.GROUP)]}
    assert (await fact(app, "bans", denied, header=OTHER_TENANT)).status_code == 403
    assert (await fact(app, "bans", denied, key=app.identity_key)).status_code == 401
    assert (await fact(app, "bans", denied, tenant=OTHER_TENANT)).json()["banned"] is False
    assert (await fact(app, "member", {"subject": fixture.EMAIL})).json()["member"] is None
    assert await command(app, "host-setup", tenant=OTHER_TENANT) is None
    other = (await fact(app, "member", {"subject": POSITIVE})).json()["member"]
    assert other["host_group"] is True and other["group_ids"] == [str(SHARED_GROUP)]
    assert (await fact(app, "bans", {"users": [other["id"], POSITIVE],
                                    "groups": other["group_ids"]})).json()["banned"] is False
    with app.engine.begin() as db:
        setup_ban.seed_scope(db, fixture.TENANT)
        db.execute(text("""
            INSERT INTO operator_bans (id,tenant_id,subject_kind,subject_id,reason,created_by,created_at)
            VALUES (:id,:tenant,'user',:user,'ordinary ban','contract',now())
        """), {"id": uuid.uuid4(), "tenant": fixture.TENANT, "user": uuid.UUID(other["id"])})
    assert await command(app, "host-setup", subject=POSITIVE) is None
    assert (await fact(app, "member", {"subject": POSITIVE})).json()["member"] is None
    assert await command(app, "host-setup") == {"user_id": str(fixture.MEMBER)}


@pytest.mark.parametrize("change", ["lifted", "wrong-group", "shared-group", "ordinary-grant"])
async def test_drift_cannot_fall_through_to_an_unbanned_host_member(installed, change):
    app = installed
    statement = {
        "lifted": "UPDATE operator_bans SET lifted_at=now() WHERE id=:ban",
        "wrong-group": "UPDATE user_group_memberships SET group_id=:shared WHERE id=:membership",
        "shared-group": """INSERT INTO user_group_memberships(id,tenant_id,user_id,group_id)
                           VALUES (:id,:tenant,:positive,:group)""",
        "ordinary-grant": "UPDATE organization_memberships SET can_purchase_leases=true WHERE user_id=:member",
    }[change]
    with app.engine.begin() as db:
        setup_ban.seed_scope(db, fixture.TENANT)
        db.execute(text(statement), fixture.BINDINGS | {
            "shared": SHARED_GROUP, "id": uuid.uuid4(),
            "positive": fixture.identifier(fixture.GENERATION, "member", fixture.TENANT, POSITIVE),
        })
    assert await command(app, "host-setup") is None
    assert await command(app, "host-scope") is None
    assert (await fact(app, "member", {"subject": fixture.SUBJECT})).json()["member"] is None
    with pytest.raises(ValueError, match="fixture differs"):
        setup_ban.provision(app.engine, app.activation, OBSERVED)


@pytest.mark.parametrize(("key", "value"), [
    (fixture.FLAG, "0"),
    ("KEYCLOAK_ISSUER", "https://auth.hyperme.sh/realms/controlplane"),
    ("USER_TEST_FIXTURE_GENERATION", ""),
    ("USER_TEST_FIXTURE_SHA256", "a" * 64),
    ("USER_SCOPED_AUTHORITY_REQUIRED", "0"),
])
async def test_seeded_fixture_is_inert_outside_exact_test_config(installed, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    assert await command(installed, "host-setup") is None
    assert await command(installed, "session-member") is None
    assert (await fact(installed, "member", {"subject": fixture.SUBJECT})).json()["member"] is None


@pytest.mark.parametrize(("key", "value"), [
    ("purpose", "host-registration"),
    ("tenant_id", OTHER_TENANT),
    ("subjects_sha256", "0" * 64),
    ("issuer", "https://auth.hyperme.sh/realms/controlplane"),
    ("subject", POSITIVE),
    ("email", "somebody@example.invalid"),
    ("enabled", False),
])
def test_seed_refuses_mismatched_owner_inputs(sealed_owner, key, value):
    engine, activation = sealed_owner
    observed = OBSERVED
    if key in activation:
        activation = activation | {key: value}
    else:
        observed = observed | {key: value}
    with pytest.raises(ValueError, match="TEST"):
        setup_ban.provision(engine, activation, observed)
    with engine.begin() as db:
        setup_ban.seed_scope(db, fixture.TENANT)
        assert db.scalar(text("SELECT count(*) FROM operator_bans")) == 0
