from pathlib import Path

"""Real PostgreSQL authority scopes under a nonprivileged FORCE-RLS owner."""
from importlib.resources import files
from types import SimpleNamespace
import uuid
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy.exc import IntegrityError
from controlplane_events.owner_schema import migrate
from user_service.authority_migrate import install
from user_service.scoped_authority import allowed, scope


@pytest.fixture
async def authority(migrated_sync_url, serve_organizations):
    name = "authority_" + uuid.uuid4().hex
    password = uuid.uuid4().hex
    root = create_engine(migrated_sync_url)
    with root.begin() as db:
        db.exec_driver_sql(
            f"CREATE ROLE \"{name}\" LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
        )
        db.exec_driver_sql(f'CREATE SCHEMA "{name}" AUTHORIZATION "{name}"')
        db.exec_driver_sql(f'ALTER ROLE "{name}" SET search_path TO "{name}",public')
    url = make_url(migrated_sync_url).set(username=name, password=password)
    sync = create_engine(url)
    migrate(
        sync,
        revision="0001_owner_schema",
        ddl=Path(__file__).parent.joinpath("fixtures/owner-schema.sql").read_text(),
    )
    install(sync)
    install(sync)
    engine = create_async_engine(url.set(drivername="postgresql+asyncpg"))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    s = SimpleNamespace(
        tenant=uuid.uuid4(),
        isolated=uuid.uuid4(),
        org=uuid.uuid4(),
        other=uuid.uuid4(),
        wrongorg=uuid.uuid4(),
        users={},
        identities={},
    )
    async with maker() as db, db.begin():
        for tenant, active in [(s.tenant, True), (s.isolated, False)]:
            await db.execute(
                text(
                    "INSERT INTO tenants(id,name,is_active) VALUES(:id,:name,:active)"
                ),
                {"id": tenant, "name": str(tenant), "active": active},
            )
        for network, actor in [
            ("hyperme.sh", "network-admin"),
            ("s3r.ch", "other-network-admin"),
        ]:
            async with scope(db, network=network):
                await db.execute(
                    text("INSERT INTO authority_networks(id) VALUES(:network)"),
                    {"network": network},
                )
                uid = uuid.uuid4()
                s.users[actor] = uid
                s.identities[actor] = uid
                await db.execute(
                    text(
                        "INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active) VALUES(:id,NULL,:sub,:email,'Test','Admin','unspecified',true)"
                    ),
                    {"id": uid, "sub": actor, "email": actor + "@example.invalid"},
                )
                await db.execute(
                    text(
                        "INSERT INTO authority_network_admins(network_id,user_id) VALUES(:network,:user)"
                    ),
                    {"network": network, "user": uid},
                )
        for tenant in [s.tenant, s.isolated]:
            async with scope(db, tenant):
                await db.execute(
                    text("INSERT INTO authority_tenants VALUES(:tenant,'hyperme.sh')"),
                    {"tenant": tenant},
                )
        for tenant, org in [
            (s.tenant, s.org),
            (s.tenant, s.other),
            (s.isolated, s.wrongorg),
        ]:
            async with scope(db, tenant):
                await db.execute(
                    text(
                        "INSERT INTO organizations(id,tenant_id,legal_name) VALUES(:id,:tenant,:name)"
                    ),
                    {"id": org, "tenant": tenant, "name": str(org)},
                )
        for actor, tenant, org, role, pays, enabled in [
            ("org-admin", s.tenant, s.org, "admin", True, True),
            ("other-org-admin", s.tenant, s.other, "admin", True, True),
            ("payer", s.tenant, s.org, "member", True, True),
            ("member", s.tenant, s.org, "member", False, True),
            ("disabled", s.tenant, s.org, "member", False, False),
            ("wrongadmin", s.isolated, s.wrongorg, "admin", False, True),
        ]:
            async with scope(db):
                gid = uuid.uuid4()
                s.identities[actor] = gid
                await db.execute(
                    text(
                        "INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active) VALUES(:id,NULL,:sub,:email,'Test','Identity','unspecified',:active)"
                    ),
                    {
                        "id": gid,
                        "sub": actor,
                        "email": actor + "@example.invalid",
                        "active": enabled,
                    },
                )
            async with scope(db, tenant):
                uid = uuid.uuid4()
                s.users[actor] = uid
                await db.execute(
                    text(
                        "INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active) VALUES(:id,:tenant,:sub,:email,'Test','Member','unspecified',:active)"
                    ),
                    {
                        "id": uid,
                        "tenant": tenant,
                        "sub": actor,
                        "email": actor + "@example.invalid",
                        "active": enabled,
                    },
                )
                await db.execute(
                    text(
                        "INSERT INTO organization_memberships VALUES(:tenant,:org,:user,:role,:pays,true)"
                    ),
                    {
                        "tenant": tenant,
                        "org": org,
                        "user": uid,
                        "role": role,
                        "pays": pays,
                    },
                )
                if actor == "wrongadmin":
                    rid = uuid.uuid4()
                    await db.execute(
                        text(
                            "INSERT INTO roles(id,tenant_id,name,permissions) VALUES(:id,:tenant,'admin','[]'::jsonb)"
                        ),
                        {"id": rid, "tenant": tenant},
                    )
                    await db.execute(
                        text("UPDATE users SET role_id=:role WHERE id=:user"),
                        {"role": rid, "user": uid},
                    )
    serve_organizations(sync)
    s.maker, s.engine, s.sync = maker, engine, sync
    try:
        yield s
    finally:
        await engine.dispose()
        sync.dispose()
        with root.begin() as db:
            db.exec_driver_sql(f'DROP SCHEMA "{name}" CASCADE')
            db.exec_driver_sql(f'DROP ROLE "{name}"')
        root.dispose()


async def check(s, subject, action, **scope_values):
    async with s.maker() as db, db.begin():
        return await allowed(db, subject=subject, action=action, **scope_values)


async def test_network_admin_is_not_cross_network_or_billing_authority(authority):
    s = authority
    assert await check(s, "network-admin", "network.admin", network="hyperme.sh")
    assert not await check(s, "network-admin", "network.admin", network="s3r.ch")
    assert not await check(s, "other-network-admin", "tenant.admin", tenant=s.tenant)
    assert await check(s, "network-admin", "tenant.admin", tenant=s.tenant)
    assert not await check(
        s, "network-admin", "lease.purchase", tenant=s.tenant, organization=s.org
    )


async def test_org_admin_is_only_own_org(authority):
    s = authority
    assert await check(
        s, "org-admin", "organization.admin", tenant=s.tenant, organization=s.org
    )
    assert not await check(
        s, "org-admin", "organization.admin", tenant=s.tenant, organization=s.other
    )
    assert not await check(s, "org-admin", "tenant.admin", tenant=s.tenant)
    assert not await check(s, "org-admin", "network.admin", network="hyperme.sh")
    assert not await check(s, "org-admin", "approval.resolve", tenant=s.tenant)


async def test_paying_nonbilling_disabled_and_unassociated_members(authority):
    s = authority
    assert await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    for actor in ["member", "disabled", "unassociated"]:
        assert not await check(
            s, actor, "lease.purchase", tenant=s.tenant, organization=s.org
        )
    assert not await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.other
    )
    assert not await check(
        s, "payer", "organization.admin", tenant=s.tenant, organization=s.org
    )


async def test_wrongadmin_retains_local_grant_but_inactive_tenant_refuses(authority):
    s = authority
    async with s.maker() as db, db.begin(), scope(db, s.isolated):
        assert await db.scalar(
            text(
                "SELECT role='admin' FROM organization_memberships WHERE user_id=:user"
            ),
            {"user": s.users["wrongadmin"]},
        )
    assert not await check(
        s,
        "wrongadmin",
        "organization.admin",
        tenant=s.isolated,
        organization=s.wrongorg,
    )
    assert not await check(
        s, "wrongadmin", "organization.admin", tenant=s.tenant, organization=s.org
    )


async def test_current_membership_revocation_and_profile_deactivation(authority):
    s = authority
    assert await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        await db.execute(
            text("UPDATE organization_memberships SET enabled=false WHERE user_id=:id"),
            {"id": s.users["payer"]},
        )
        await db.execute(
            text("UPDATE users SET is_active=false WHERE id=:id"),
            {"id": s.users["org-admin"]},
        )
    assert not await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    assert not await check(
        s, "org-admin", "organization.admin", tenant=s.tenant, organization=s.org
    )


async def test_database_rejects_cross_tenant_membership(authority):
    s = authority
    with pytest.raises(IntegrityError):
        async with s.maker() as db, db.begin(), scope(db, s.tenant):
            await db.execute(
                text(
                    "INSERT INTO organization_memberships VALUES(:tenant,:org,:user,'admin',true,true)"
                ),
                {"tenant": s.tenant, "org": s.wrongorg, "user": s.users["payer"]},
            )


@pytest.fixture
async def authority_http(authority, monkeypatch):
    from fastapi import FastAPI
    import httpx
    from api.core import config
    from api.infrastructure.persistence.db_session import get_db_session
    from user_service.authority_routes import router

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(
        config.settings,
        "api_key_exchange_jwt_secret",
        "fixture-scope-secret-at-least-thirty-two-bytes",
    )
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")

    async def session():
        async with authority.maker() as db, db.begin():
            yield db

    app.dependency_overrides[get_db_session] = session
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app), base_url="http://owner.test"
    ) as client:
        yield client


def headers(s, actor, tenant=None):
    from auth_service import session_store

    tid = tenant or s.tenant
    token, _ = session_store.issue(
        "renter",
        claims={
            "sub": actor,
            "email": actor + "@example.invalid",
            "azp": "controlplane-frontend",
            "amr": ["pwd"],
            "realm_access": {"roles": ["admin"]},
            "permissions": ["*"],
        },
        tenant_id=tid,
    )
    return {"Authorization": "Bearer " + token, "X-Tenant-ID": str(tid)}


async def test_http_current_subject_scope_and_tenant_binding(authority, authority_http):
    s = authority
    c = authority_http
    body = dict(
        version=1,
        request_id=str(uuid.uuid4()),
        action="organization.admin",
        tenant_id=str(s.tenant),
        organization_id=str(s.org),
    )
    reply = await c.post(
        "/api/v1/authority/check", headers=headers(s, "org-admin"), json=body
    )
    assert reply.status_code == 200, reply.text
    assert reply.json()["allowed"] is True and reply.json()["subject"] == "org-admin"
    assert reply.headers["cache-control"] == "no-store"
    denied = await c.post(
        "/api/v1/authority/check", headers=headers(s, "other-org-admin"), json=body
    )
    assert denied.status_code == 200 and denied.json()["allowed"] is False
    mismatch = await c.post(
        "/api/v1/authority/check",
        headers=headers(s, "org-admin", s.isolated),
        json=body,
    )
    assert mismatch.status_code == 403
    forged = await c.post(
        "/api/v1/authority/check",
        headers=headers(s, "member"),
        json={**body, "subject": "network-admin"},
    )
    assert forged.status_code == 422


async def test_recovery_cancel_checks_signed_subject_and_current_network_admin(authority, authority_http):
    network = "hyperme.sh"
    actor = "network-admin"
    token_headers = headers(authority, actor)
    path = "/api/v1/authority/check"
    body = dict(
        request_id=str(uuid.uuid4()),
        action="network.recovery.cancel",
        network=network,
        cancel_subject=actor,
    )

    accepted = await authority_http.post(path, headers=token_headers, json=body)
    assert accepted.status_code == 200
    assert accepted.headers["cache-control"] == "no-store"
    assert accepted.json()["allowed"] is True
    assert accepted.json()["subject"] == actor

    for signed_subject, requester, target in [
        ("member", "member", network),
        (actor, "member", network),
        ("member", actor, network),
        (actor, actor, "s3r.ch"),
    ]:
        denied = await authority_http.post(
            path,
            headers=headers(authority, requester),
            json={**body, "cancel_subject": signed_subject, "network": target},
        )
        assert denied.status_code == 200
        assert denied.json()["allowed"] is False

    for invalid in [{"cancel_subject": None}, {"tenant_id": str(authority.tenant)}, {"action": "network.admin"}]:
        invalid_response = await authority_http.post(path, headers=token_headers, json={**body, **invalid})
        assert invalid_response.status_code == 422

    async with authority.maker() as db, db.begin(), scope(db, network=network):
        await db.execute(
            text("UPDATE authority_network_admins SET enabled=false WHERE network_id=:network"),
            {"network": network},
        )
    revoked = await authority_http.post(path, headers=token_headers, json=body)
    assert revoked.status_code == 200
    assert revoked.json()["allowed"] is False


async def test_http_org_member_crud_does_not_grant_tenant_or_network_authority(
    authority, authority_http
):
    s = authority
    c = authority_http
    path = f'/api/v1/organizations/{s.org}/members/{s.users["payer"]}'
    body = dict(user_id=str(s.users["payer"]), role="member", can_purchase_leases=False)
    refused = await c.put(path, headers=headers(s, "other-org-admin"), json=body)
    assert refused.status_code == 403
    assert await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    changed = await c.put(path, headers=headers(s, "org-admin"), json=body)
    assert changed.status_code == 200, changed.text
    assert not await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    bad = await c.put(
        path, headers=headers(s, "org-admin"), json={**body, "role": "network-admin"}
    )
    assert bad.status_code == 422
    assert (await c.delete(path, headers=headers(s, "org-admin"))).status_code == 204
    assert not await check(
        s, "payer", "organization.read", tenant=s.tenant, organization=s.org
    )
    assert await check(
        s, "other-org-admin", "lease.purchase", tenant=s.tenant, organization=s.other
    )


async def test_wrongadmin_own_scope_positive_in_disposable_active_variant(authority):
    # This changes only the isolated local PostgreSQL fixture, never shared TEST.
    s = authority
    async with s.maker() as db, db.begin():
        await db.execute(
            text("UPDATE tenants SET is_active=true WHERE id=:id"), {"id": s.isolated}
        )
    assert await check(s, "wrongadmin", "tenant.admin", tenant=s.isolated)
    assert await check(
        s,
        "wrongadmin",
        "organization.admin",
        tenant=s.isolated,
        organization=s.wrongorg,
    )
    assert not await check(
        s, "wrongadmin", "organization.admin", tenant=s.tenant, organization=s.org
    )
    assert not await check(s, "wrongadmin", "network.admin", network="hyperme.sh")


async def test_disabled_network_does_not_leave_local_admin_authority(authority):
    s = authority
    async with s.maker() as db, db.begin(), scope(db, network="hyperme.sh"):
        await db.execute(
            text("UPDATE authority_networks SET enabled=false WHERE id='hyperme.sh'")
        )
    assert not await check(s, "network-admin", "tenant.admin", tenant=s.tenant)
    assert not await check(
        s, "org-admin", "organization.admin", tenant=s.tenant, organization=s.org
    )


async def test_global_identity_disable_refuses_still_active_org_membership(authority):
    s = authority
    assert await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )
    async with s.maker() as db, db.begin(), scope(db):
        await db.execute(
            text("UPDATE users SET is_active=false WHERE id=:id"),
            {"id": s.identities["payer"]},
        )
    assert not await check(
        s, "payer", "lease.purchase", tenant=s.tenant, organization=s.org
    )


async def test_member_listing_accepts_the_organization_session_issued_by_auth(authority, monkeypatch):
    import httpx
    from api.core import config
    from auth_service import outbox, scoped_session
    from auth_service.deps import get_access_token_claims
    from fastapi import FastAPI
    from user_service.app import create_app
    from user_service.scoped_authority import tenant_network

    s = authority
    generation = "test-member-list"
    digest = "a" * 64
    async with s.maker() as db, db.begin():
        await db.execute(
            text(
                "INSERT INTO authority_fixture_generation "
                "(generation,manifest_sha256,subjects_sha256,source_sha) "
                "VALUES (:generation,:digest,:digest,:source)"
            ),
            {"generation": generation, "digest": digest, "source": "b" * 40},
        )
        network = await tenant_network(db, s.tenant)

    async def verified_identity():
        return {"sub": "org-admin", "azp": "controlplane-frontend", "amr": ["pwd"]}

    async def current_scope(subject, tenant, organization):
        assert (subject, tenant, organization) == ("org-admin", s.tenant, s.org)
        return scoped_session.ScopeGrant(
            subject=subject, user_id=s.users[subject], network_id=network, tenant_id=tenant,
            organization_id=organization, role="admin", can_purchase=True,
            generation=generation, manifest_sha256=digest,
        )

    async def publish_auth_event(**_):
        return None

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(scoped_session, "current_scope", current_scope)
    monkeypatch.setattr(outbox, "publish_auth_event", publish_auth_event)
    shared_key = "fixture-canonical-session-key-" + "a" * 32
    monkeypatch.setattr(config.settings, "api_key_exchange_jwt_secret", shared_key)

    auth = FastAPI()
    auth.include_router(scoped_session.router, prefix="/auth")
    auth.dependency_overrides[get_access_token_claims] = verified_identity
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=auth), base_url="http://auth.test") as client:
        issued = await client.post("/auth/scoped-session", json={
            "tenant_id": str(s.tenant), "organization_id": str(s.org),
        })
    assert issued.status_code == 200

    user = create_app(test_event_sink=[])
    user.state.session_maker = s.maker
    headers = {"Authorization": "Bearer " + issued.json()["access_token"], "X-Tenant-ID": str(s.tenant)}
    own = f"/api/v1/organizations/{s.org}/members"
    other = f"/api/v1/organizations/{s.other}/members"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=user), base_url="http://user.test") as client:
        result = await client.get(own, headers=headers)
        assert result.status_code == 200
        assert result.json()["organization_id"] == str(s.org)
        assert (await client.get(other, headers=headers)).status_code == 403

        # The valid session is refused if issuer and verifier disagree on their key.
        monkeypatch.setattr(config.settings, "api_key_exchange_jwt_secret", "different-fixture-key-" + "e" * 32)
        assert (await client.get(own, headers=headers)).status_code == 401


async def test_signed_org_selection_limits_even_two_current_memberships(
    authority, authority_http, monkeypatch
):
    from auth_service import session_store

    s = authority
    async with s.maker() as db, db.begin():
        await db.execute(
            text(
                "INSERT INTO authority_fixture_generation(generation,manifest_sha256,subjects_sha256,source_sha) VALUES('local-selection',:digest,:digest,:source)"
            ),
            {"digest": "a" * 64, "source": "b" * 40},
        )
        async with scope(db, s.tenant):
            await db.execute(
                text(
                    "INSERT INTO organization_memberships(tenant_id,organization_id,user_id,role,can_purchase_leases) VALUES(:tenant,:org,:user,'admin',true)"
                ),
                {"tenant": s.tenant, "org": s.other, "user": s.users["org-admin"]},
            )

    def selected(org, network="hyperme.sh"):
        token, _ = session_store.issue(
            "organization",
            claims={"sub": "org-admin", "azp": "controlplane-frontend", "amr": ["pwd"]},
            tenant_id=s.tenant,
            scope_claims={
                "scope_version": 1,
                "scope_kind": "organization",
                "organization_id": str(org),
                "network_id": network,
                "scope_generation": "local-selection",
                "scope_manifest_sha256": "a" * 64,
            },
        )
        return {"Authorization": "Bearer " + token, "X-Tenant-ID": str(s.tenant)}

    # Bind the helper to the actual local fixture network, without relying on JWT roles.
    from user_service.scoped_authority import tenant_network

    async with s.maker() as db:
        network = await tenant_network(db, s.tenant)
    own = f"/api/v1/organizations/{s.org}/members"
    other = f"/api/v1/organizations/{s.other}/members"
    result = await authority_http.get(own, headers=selected(s.org, network))
    assert result.status_code == 200, result.text
    result = await authority_http.get(
        other, headers={**selected(s.org, network), "X-Organization-ID": str(s.other)}
    )
    assert result.status_code == 403, result.text
    assert (
        await authority_http.get(other, headers=selected(s.other, network))
    ).status_code == 200
    assert (
        await authority_http.get(own, headers=selected(s.org, "wrong-network"))
    ).status_code == 403

    # Exercise the actual legacy org read/IdP mutation routes under the same
    # canonical graph and signed session, rather than only the new member API.
    from user_service.app import create_app
    import httpx

    from user_service import organization_directory

    async def detail(tenant, organization):
        assert (tenant, organization) == (s.tenant, s.org)
        return dict(tenant_id=tenant, id=organization, legal_name="Selected")

    monkeypatch.setattr(organization_directory, "detail", detail)
    app = create_app(test_event_sink=[])
    app.state.session_maker = s.maker
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app), base_url="http://owner.test"
    ) as client:
        assert (
            await client.get(
                f"/api/v1/organizations/{s.org}", headers=selected(s.org, network)
            )
        ).status_code == 200
        before = None
        async with s.maker() as db, scope(db, s.tenant):
            before = (
                await db.execute(
                    text("SELECT * FROM organization_idp_links ORDER BY id")
                )
            ).all()
        assert (
            await client.get(
                f"/api/v1/organizations/{s.other}", headers=selected(s.org, network)
            )
        ).status_code == 403
        assert (
            await client.delete(
                f"/api/v1/organizations/{s.other}/idp-links/{uuid.uuid4()}",
                headers=selected(s.org, network),
            )
        ).status_code == 403
        async with s.maker() as db, scope(db, s.tenant):
            assert (
                await db.execute(
                    text("SELECT * FROM organization_idp_links ORDER BY id")
                )
            ).all() == before


@pytest.fixture
def login_context(authority, monkeypatch):
    issuer = "https://identity.test/realms/test"
    monkeypatch.setenv("USER_LOGIN_TENANT_ID", str(authority.tenant))
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("KEYCLOAK_ISSUER", issuer)
    monkeypatch.setenv("USER_LOGIN_CLIENT_ID", "portal")
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_maker=authority.maker)))
    claims = {"iss": issuer, "azp": "portal", "sub": "new-person", "email_verified": True, "email": "individual@example.test"}
    return request, claims


@pytest.mark.asyncio
async def test_verified_first_login_creates_only_individual_profiles(authority, login_context):
    import asyncio
    from fastapi import HTTPException
    from auth_service.schemas import AuthMeResponse
    from user_service.scope_adapter import establish_login_tenant
    from user_service.identity_tenant_switch import authorize_tenant_switch
    from user_service.identity_session_member import authorize_session_member

    request, claims = login_context
    results = await asyncio.gather(*(establish_login_tenant(request, claims) for _ in range(8)))
    assert all(r.status_code == 204 for r in results)
    async with authority.maker() as db, db.begin():
        for target in (None, authority.tenant):
            async with scope(db, target):
                rows = (await db.execute(text("SELECT role_id FROM users WHERE keycloak_sub='new-person' AND tenant_id IS NOT DISTINCT FROM CAST(:t AS uuid)"), {"t":target})).all()
                assert rows == [(None,)]
        assert not await allowed(db, subject="new-person", tenant=authority.tenant, organization=authority.org, action="organization.read")
        # Provisioning must lead to a usable individual context. Caller role and
        # contact claims must not confer the authority of an existing admin.
        actor = AuthMeResponse(sub="new-person", email="network-admin@example.invalid", roles=["admin"])
        grant = await authorize_tenant_switch(actor, authority.tenant, db)
        assert grant is not None and grant.role_name == "user"
        assert grant.permissions == () and grant.groups == ()
        member = await authorize_session_member("new-person", authority.tenant, db)
        assert member is not None and member.user_id == grant.user_id
        assert await authorize_tenant_switch(actor, authority.isolated, db) is None
        assert not await allowed(db, subject="new-person", tenant=authority.tenant, action="tenant.admin")
        assert not await allowed(db, subject="new-person", network="hyperme.sh", action="network.admin")
        assert not await allowed(db, subject="new-person", tenant=authority.tenant, organization=authority.org, action="lease.purchase")
    with pytest.raises(HTTPException) as refused:
        await establish_login_tenant(request, dict(claims, sub="different-person"))
    assert refused.value.status_code == 409


@pytest.mark.parametrize("profile", ["identity", "tenant"])
async def test_first_login_never_reactivates_disabled_profiles(authority, login_context, profile):
    from fastapi import HTTPException
    from auth_service.schemas import AuthMeResponse
    from user_service.scope_adapter import establish_login_tenant
    from user_service.identity_tenant_switch import authorize_tenant_switch
    from user_service.identity_session_member import authorize_session_member

    request, claims = login_context
    await establish_login_tenant(request, claims)
    target = None if profile == "identity" else authority.tenant
    async with authority.maker() as db, db.begin(), scope(db, target):
        await db.execute(text("UPDATE users SET is_active=false WHERE keycloak_sub=:sub"), {"sub": claims["sub"]})
    if profile == "identity":
        with pytest.raises(HTTPException) as denied:
            await establish_login_tenant(request, claims)
        assert denied.value.status_code == 403
    else:
        # Repeated callbacks preserve a managed destination and never repair it.
        assert (await establish_login_tenant(request, claims)).status_code == 204
    async with authority.maker() as db, db.begin():
        assert await authorize_tenant_switch(AuthMeResponse(sub=claims["sub"]), authority.tenant, db) is None
        assert await authorize_session_member(claims["sub"], authority.tenant, db) is None
        async with scope(db, target):
            assert await db.scalar(text("SELECT is_active FROM users WHERE keycloak_sub=:sub"), {"sub": claims["sub"]}) is False


@pytest.mark.parametrize("change", [
    {"iss": "https://other.test/realms/test"}, {"azp": "different-client"},
    {"sub": " "}, {"email_verified": False}, {"email": ""},
])
async def test_login_refuses_untrusted_claims_without_provisioning(authority, login_context, change):
    from fastapi import HTTPException
    from user_service.scope_adapter import establish_login_tenant

    request, claims = login_context
    with pytest.raises(HTTPException) as denied:
        await establish_login_tenant(request, dict(claims, **change))
    assert denied.value.status_code == 403
    async with authority.maker() as db, db.begin():
        for target in (None, authority.tenant):
            async with scope(db, target):
                assert not await db.scalar(text("SELECT EXISTS(SELECT 1 FROM users WHERE email=:email)"), {"email": claims["email"]})


@pytest.mark.parametrize("setting,status", [("invalid", 503), ("missing", 503), ("off", 503), ("inactive", 403)])
async def test_login_requires_active_deployment_binding(authority, login_context, monkeypatch, setting, status):
    from fastapi import HTTPException
    from user_service.scope_adapter import establish_login_tenant

    request, claims = login_context
    if setting == "invalid":
        monkeypatch.setenv("USER_LOGIN_TENANT_ID", "not-a-uuid")
    elif setting == "missing":
        monkeypatch.delenv("USER_LOGIN_TENANT_ID")
    elif setting == "off":
        monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "0")
    else:
        monkeypatch.setenv("USER_LOGIN_TENANT_ID", str(authority.isolated))
    with pytest.raises(HTTPException) as denied:
        await establish_login_tenant(request, claims)
    assert denied.value.status_code == status
    async with authority.maker() as db, db.begin(), scope(db):
        assert not await db.scalar(text("SELECT EXISTS(SELECT 1 FROM users WHERE keycloak_sub=:sub)"), {"sub": claims["sub"]})


@pytest.mark.parametrize("actor", ["network-admin", "other-network-admin", "wrongadmin"])
async def test_login_preserves_managed_profiles_without_new_tenant_membership(authority, login_context, actor):
    from user_service.scope_adapter import establish_login_tenant

    request, claims = login_context

    async def snapshot():
        async with authority.maker() as db, db.begin():
            rows = []
            for target in (None, authority.tenant, authority.isolated):
                async with scope(db, target):
                    rows += (await db.execute(text("SELECT id,tenant_id,role_id,sso_provider_id,is_active FROM users WHERE keycloak_sub=:sub ORDER BY id"), {"sub": actor})).all()
            return rows

    before = await snapshot()
    assert (await establish_login_tenant(request, dict(claims, sub=actor))).status_code == 204
    assert await snapshot() == before


async def test_roleless_session_change_does_not_accept_foreign_assigned_role(authority, login_context):
    from auth_service.schemas import AuthMeResponse
    from user_service.scope_adapter import establish_login_tenant
    from user_service.identity_tenant_switch import authorize_tenant_switch

    request, claims = login_context
    await establish_login_tenant(request, claims)
    rid = uuid.uuid4()
    async with authority.maker() as db, db.begin():
        async with scope(db, authority.isolated):
            await db.execute(text("INSERT INTO roles(id,tenant_id,name,permissions) VALUES(:id,:tenant,'foreign-admin','[\"*\"]'::jsonb)"), {"id": rid, "tenant": authority.isolated})
        async with scope(db, authority.tenant):
            await db.execute(text("UPDATE users SET role_id=:role WHERE keycloak_sub=:sub"), {"role": rid, "sub": claims["sub"]})
        assert await authorize_tenant_switch(AuthMeResponse(sub=claims["sub"]), authority.tenant, db) is None


@pytest.fixture
async def startup(authority, tmp_path, monkeypatch):
    import json
    from user_service.startup_migrate import install as install_startup
    install_startup(authority.sync)
    install_startup(authority.sync)
    config = json.loads(Path(__file__).with_name('fixtures').joinpath('startup-identity.json').read_text())
    config['owner'].update(tenant_id=str(authority.tenant), network_id='hyperme.sh')
    for org in config['binding']['organizations'].values():org['tenant_id']=str(authority.tenant)
    from user_service._startup_contract import binding_fingerprint
    config['binding_sha256']=binding_fingerprint(config['binding'])
    path=tmp_path/'startup.json';path.write_text(json.dumps(config));path.chmod(0o600)
    monkeypatch.setenv('STARTUP_IDENTITY_ENABLED','1')
    monkeypatch.setenv('STARTUP_IDENTITY_CONFIG_FILE',str(path))
    return authority, config


async def test_startup_concurrent_creation_and_broker_replay(startup):
    import asyncio
    from user_service.startup_identity import reconcile, bind_broker
    s, config = startup
    async def run():
        async with s.maker() as db, db.begin():
            return await reconcile(db, config)
    results = await asyncio.gather(*(run() for _ in range(8)))
    assert all(result == results[0] for result in results)
    result = results[0]
    org_slugs = sorted(config['binding']['organizations'])
    assert [o['slug'] for o in result['organizations']] == org_slugs
    assert len({o['id'] for o in result['organizations']}) == len(org_slugs)
    for _ in range(2):
        async with s.maker() as db, db.begin():
            bound = await bind_broker(db, config, result['person_id'])
            assert bound['broker_subject'] == result['person_id']
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        assert await db.scalar(text('SELECT count(*) FROM startup_identity_bindings')) == 1
        assert await db.scalar(text('SELECT count(*) FROM startup_organizations')) == len(org_slugs)
        assert await db.scalar(text('SELECT count(*) FROM startup_organization_owners')) == len(org_slugs)
        assert await db.scalar(text('SELECT count(*) FROM organizations WHERE id=:id'), {'id':s.org}) == 1
    assert (await run())['broker_subject'] == result['person_id']
    from user_service.scope_adapter import check as scope_check
    from user_service.scope_api import AuthorityBody
    from starlette.responses import Response
    from unittest.mock import patch
    with patch.dict('os.environ',{'USER_SCOPED_AUTHORITY_REQUIRED':'1'}):
        grant=await scope_check(AuthorityBody(subject=result['person_id'],tenant_id=s.tenant,
            organization_id=uuid.UUID(result['organizations'][0]['id']),capability='member'),
            SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_maker=s.maker))),Response(),caller='AUTH')
    assert str(grant['user_id'])==result['person_id']
    assert grant['generation']=='startup-v1' and grant['manifest_sha256']==result['mapping_sha256']
    for org in result['organizations']:
        assert await check(s,result['person_id'],'organization.admin',tenant=s.tenant,organization=uuid.UUID(org['id']))
    assert not await check(s,result['person_id'],'organization.admin',tenant=s.tenant,organization=s.other)
    assert not await check(s,result['person_id'],'network.admin',network='hyperme.sh')
    assert not await check(s,result['person_id'],'tenant.admin',tenant=s.tenant)
    async with s.maker() as db, db.begin(), scope(db,s.tenant):
        assert await db.scalar(text('SELECT count(*) FROM users WHERE sso_provider_id=:key'),
            {'key':'entra:'+config['binding']['entra']['tenant_id']+':'+config['binding']['entra']['object_id']}) == 1
    from user_service.startup_identity import startup_organization_member
    org_id = uuid.UUID(result['organizations'][0]['id'])
    with patch('user_service.organization_memberships.member', side_effect=AssertionError):
        async with s.maker() as db, db.begin():
            member = await startup_organization_member(db, s.tenant, org_id, result['person_id'])
            assert str(member['user_id']) == result['person_id']
            async with scope(db, s.tenant):
                await db.execute(text("""UPDATE organization_memberships SET enabled=false
                    WHERE tenant_id=:tenant AND organization_id=:org AND user_id=:person"""),
                    {'tenant': s.tenant, 'org': org_id, 'person': member['user_id']})
            assert await startup_organization_member(db, s.tenant, org_id, result['person_id']) is None


async def test_test_oidc_startup_extends_the_sealed_schema_and_pins_the_subject(startup, monkeypatch):
    from user_service._startup_contract import binding_fingerprint
    from user_service.startup_github_fixture import require_test_owner
    from user_service.startup_identity import bind_broker, reconcile, StartupConflict
    from user_service.startup_migrate import install

    s, config = startup
    with pytest.raises(ValueError, match='TEST User schema owner'):
        with s.sync.connect() as db:
            require_test_owner(db)
    monkeypatch.setattr('user_service.startup_github_fixture.require_test_owner', lambda db: None)
    install(s.sync, synthetic=True)
    install(s.sync)
    install(s.sync, synthetic=True)

    upstream, canonical = str(uuid.uuid4()), str(uuid.uuid4())
    config['binding'].pop('entra')
    config['binding'].update(version=2, oidc={
        'issuer': 'https://auth.test.hyperme.sh/realms/startup-nightly', 'broker': 'startup-nightly',
        'subject': upstream, 'broker_subject': canonical,
    }, keycloak_admin={'realm': 'controlplane', 'enabled': False})
    config['binding_sha256'] = binding_fingerprint(config['binding'])
    config['owner'].update(profile={'email': 'owner@startup-nightly.invalid'},
                           broker={'issuer': 'https://auth.test.hyperme.sh/realms/controlplane',
                                   'audience': 'startup-client'})
    async with s.maker() as db, db.begin():
        result = await reconcile(db, config)
        assert result['person_id'] == canonical
        with pytest.raises(StartupConflict, match='Broker subject conflicts'):
            await bind_broker(db, config, upstream)
        assert (await bind_broker(db, config, canonical))['broker_subject'] == canonical
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        row = (await db.execute(text("""SELECT entra_tenant_id,entra_account_id,oidc_upstream_subject
            FROM startup_identity_bindings WHERE tenant_id=:tenant"""), {'tenant': s.tenant})).one()
        assert tuple(row) == (None, None, uuid.UUID(upstream))


async def test_startup_rollback_then_retry_and_no_email_takeover(startup):
    from user_service.startup_identity import reconcile, StartupConflict
    s, config = startup
    with pytest.raises(RuntimeError, match='interrupted'):
        async with s.maker() as db, db.begin():
            await reconcile(db, config)
            raise RuntimeError('interrupted before commit')
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        assert await db.scalar(text('SELECT count(*) FROM startup_identity_bindings')) == 0
        await db.execute(text("INSERT INTO users(id,tenant_id,email,first_name,last_name,gender,is_active) VALUES(:id,:tenant,:email,'Other','Person','unspecified',true)"),
            {'id':uuid.uuid4(), 'tenant':s.tenant, 'email':config['owner']['profile']['email']})
    with pytest.raises(StartupConflict, match='external_binding'):
        async with s.maker() as db, db.begin():
            await reconcile(db, config)
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        assert await db.scalar(text('SELECT count(*) FROM startup_organizations')) == 0
        await db.execute(text('DELETE FROM users WHERE tenant_id=:tenant AND email=:email'), {'tenant':s.tenant,'email':config['owner']['profile']['email']})
    async with s.maker() as db, db.begin():
        result = await reconcile(db, config)
    assert result['status'] == 'reconciled'


async def test_startup_conflicts_preserve_grants_and_tenant_isolation(startup):
    from user_service.startup_identity import reconcile, bind_broker, StartupConflict
    s, config = startup
    async with s.maker() as db, db.begin():
        result = await reconcile(db, config)
    import copy
    from user_service._startup_contract import binding_fingerprint
    for field in ('object_id','tenant_id'):
        changed=copy.deepcopy(config);changed['binding']['entra'][field]=str(uuid.uuid4())
        changed['binding']['entra']['issuer']='https://login.microsoftonline.com/'+changed['binding']['entra']['tenant_id']+'/v2.0'
        changed['binding_sha256']=binding_fingerprint(changed['binding'])
        with pytest.raises(StartupConflict, match='mapping differs'):
            async with s.maker() as db, db.begin():
                await reconcile(db, changed)
    with pytest.raises(StartupConflict, match='Broker subject conflicts'):
        async with s.maker() as db, db.begin():
            await bind_broker(db, config, 'another-person')
    async with s.maker() as db, db.begin(), scope(db, s.isolated):
        assert await db.scalar(text('SELECT count(*) FROM startup_identity_bindings')) == 0
        assert await db.scalar(text('SELECT count(*) FROM startup_organization_owners')) == 0
    async with s.maker() as db, db.begin(), scope(db, s.tenant):
        await db.execute(text("UPDATE organization_memberships SET enabled=false WHERE user_id=:id"), {'id':uuid.UUID(result['person_id'])})
    with pytest.raises(StartupConflict, match='membership differs'):
        async with s.maker() as db, db.begin():
            await reconcile(db, config)


async def test_startup_adopts_existing_person_with_active_platform_identity(startup,monkeypatch):
    from user_service.startup_identity import reconcile,bind_broker,external_key,startup_scope_identity
    from user_service.scope_adapter import check as scope_check
    from user_service.scope_api import AuthorityBody
    from starlette.responses import Response
    s,config=startup;subject='existing-configured-subject';person,platform=uuid.uuid4(),uuid.uuid4()
    async with s.maker() as db,db.begin():
        for tenant,uid,external in ((None,platform,None),(s.tenant,person,external_key(config))):
            async with scope(db,tenant):
                await db.execute(text("INSERT INTO users(id,tenant_id,keycloak_sub,email,first_name,last_name,gender,is_active,sso_provider_id) VALUES(:id,:tenant,:sub,:email,'Existing','Person','unspecified',true,:external)"),
                    {'id':uid,'tenant':tenant,'sub':subject,'email':config['owner']['profile']['email'],'external':external})
        result=await reconcile(db,config)
        assert result['person_id']==str(person) and result['broker_subject']==subject
        await bind_broker(db,config,subject)
    monkeypatch.setenv('USER_SCOPED_AUTHORITY_REQUIRED','1')
    request=SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(session_maker=s.maker)))
    body=AuthorityBody(subject=subject,tenant_id=s.tenant,organization_id=uuid.UUID(result['organizations'][0]['id']),capability='member')
    grant=await scope_check(body,request,Response(),caller='AUTH')
    assert str(grant['user_id'])==str(person) and grant['generation']=='startup-v1'
    assert grant['manifest_sha256']==result['mapping_sha256']
    async with s.maker() as db,db.begin(),scope(db):
        assert await db.scalar(text('SELECT count(*) FROM users WHERE tenant_id IS NULL AND keycloak_sub=:subject'),{'subject':subject})==1
        await db.execute(text('UPDATE users SET is_active=false WHERE id=:id'),{'id':platform})
    assert await scope_check(body,request,Response(),caller='AUTH') is None
    async with s.maker() as db,db.begin():assert await startup_scope_identity(db,s.tenant,subject) is None


async def test_organization_grants_require_current_plane_row(authority, monkeypatch):
    from fastapi import HTTPException
    from unittest.mock import AsyncMock
    from user_service import organization_directory
    from user_service.scoped_authority import readable_organization

    s = authority
    lookup = AsyncMock(side_effect=HTTPException(404, "Organization not found"))
    monkeypatch.setattr(organization_directory, "detail", lookup)
    target = dict(tenant=s.tenant, organization=s.org)
    assert not await check(s, "network-admin", "lease.purchase", **target)
    lookup.assert_not_awaited()
    assert not await check(s, "network-admin", "organization.admin", **target)
    lookup.assert_awaited_once_with(s.tenant, s.org)
    assert not await check(s, "payer", "lease.purchase", **target)
    lookup.side_effect = HTTPException(503, "Organization directory unavailable")
    with pytest.raises(HTTPException) as error:
        await check(s, "payer", "organization.read", **target)
    assert error.value.status_code == 503
    lookup.reset_mock(side_effect=True)
    async with s.maker() as db, db.begin():
        assert await readable_organization(db, s.tenant, s.org, "payer") is lookup.return_value
    lookup.assert_awaited_once_with(s.tenant, s.org)
