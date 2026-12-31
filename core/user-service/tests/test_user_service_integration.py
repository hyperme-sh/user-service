from __future__ import annotations

import uuid

import httpx
import pytest
from asgi_lifespan import LifespanManager
from sqlalchemy import create_engine, text

from api.common.event_types import USER_CREATED_V1
from auth_service.deps import get_current_tenant, get_current_user
from auth_service.schemas import AuthMeResponse


@pytest.mark.asyncio
async def test_create_user_publishes_user_created(
    http_client, tenant_headers, event_sink, seed
):
    r = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "new@example.com",
            "first_name": "New",
            "last_name": "User",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["email"] == "new@example.com"
    assert body["tenant_id"] == str(seed.ta)
    types = [e["event_type"] for e in event_sink]
    assert USER_CREATED_V1 in types
    ev = next(e for e in event_sink if e["event_type"] == USER_CREATED_V1)
    assert ev["payload"]["email"] == "new@example.com"


@pytest.mark.asyncio
@pytest.mark.usefixtures("tenant_directory_plane")
async def test_list_users_only_current_tenant(
    app, http_client, tenant_headers, seed, migrated_sync_url
):
    r = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "a@example.com",
            "first_name": "A",
            "last_name": "One",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert r.status_code == 201
    eng = create_engine(migrated_sync_url)
    other_id = uuid.uuid4()
    with eng.begin() as cx:
        cx.execute(
            text(
                "INSERT INTO users (id, tenant_id, first_name, last_name, email, gender, is_active) "
                "VALUES (:id, :tid, 'B', 'User', 'b@other.com', 'unspecified', true)"
            ),
            {"id": other_id, "tid": seed.tb},
        )
    r2 = await http_client.get("/api/v1/users", headers=tenant_headers)
    assert r2.status_code == 200
    body = r2.json()
    assert "items" in body
    emails = {u["email"] for u in body["items"]}
    assert "a@example.com" in emails
    assert "b@other.com" not in emails


@pytest.fixture
def tenant_directory_plane(monkeypatch, migrated_sync_url):
    """Expose the test writer's rows through the private Plane response shape."""
    from user_service import tenant_directory

    engine = create_engine(migrated_sync_url)

    def change_role(db, query, errors):
        from fastapi import HTTPException

        row = db.execute(text("""
            SELECT role_id FROM users WHERE tenant_id=:tenant_id AND id=:user_id AND deleted_at IS NULL
        """), query).one_or_none()
        if row is None:
            raise HTTPException(404, errors[404])
        assign = query["operation"] == "assign"
        if assign and not db.scalar(text("SELECT id FROM roles WHERE tenant_id=:tenant_id AND id=:role_id"), query):
            raise HTTPException(424, errors[424])
        if (str(row.role_id) == query["role_id"]) == assign:
            raise HTTPException(409, errors[409])
        user = db.execute(text("""
            UPDATE users SET role_id=:target WHERE tenant_id=:tenant_id AND id=:user_id
            RETURNING id, tenant_id, email, first_name, last_name, gender, is_active,
                      deleted_at, sociacl_attributes, role_id
        """), dict(query, target=query["role_id"] if assign else None)).mappings().one()
        return dict(query, user=dict(user))

    async def read(query, caller, **kwargs):
        if kwargs["operation"] == "tenant-role":
            assert kwargs["token_env_var"] == "PLANE_USER_TENANT_ROLE_TOKEN"
            with engine.begin() as db:
                db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
                return change_role(db, query, kwargs["errors"])
        assert kwargs["operation"] == "tenant-users"
        assert kwargs["token_env_var"] == "PLANE_USER_TENANT_DIRECTORY_TOKEN"
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
            rows = db.execute(text("""
                SELECT id, tenant_id, email, first_name, last_name, gender, is_active,
                       deleted_at, sociacl_attributes, role_id
                FROM users WHERE tenant_id=:tenant_id AND deleted_at IS NULL
                AND (email ILIKE :term OR first_name ILIKE :term OR last_name ILIKE :term)
                ORDER BY email, id
            """), dict(query, term="%" + (query["q"] or "").strip() + "%")).mappings().all()
            start = query["offset"]
            return dict(query, items=[dict(row) for row in rows[start:start + query["limit"]]], total=len(rows))

    monkeypatch.setattr(tenant_directory, "plane_post", read)
    try:
        yield
    finally:
        engine.dispose()


@pytest.fixture
def membership_plane(monkeypatch, migrated_sync_url):
    """Mirror successful Plane writes in the directory fixture used by legacy readers."""
    from user_service import membership_changes

    calls = []
    engine = create_engine(migrated_sync_url)

    async def post(query, caller, **kwargs):
        assert kwargs["operation"] == "group-membership/change"
        calls.append(query)
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
            if query["operation"] == "add":
                key = uuid.uuid4()
                db.execute(text("""
                    INSERT INTO user_group_memberships (id, tenant_id, user_id, group_id)
                    VALUES (:id, :tenant_id, :user_id, :group_id)
                """), dict(query, id=key))
            else:
                key = db.execute(text("""
                    DELETE FROM user_group_memberships
                    WHERE tenant_id=:tenant_id AND user_id=:user_id AND group_id=:group_id RETURNING id
                """), query).scalar_one()
        return {"id": str(key)}

    async def directory(query, caller, **kwargs):
        if kwargs["operation"] == "group-create":
            from fastapi import HTTPException
            assert kwargs["token_env_var"] == "PLANE_USER_GROUP_CREATE_TOKEN"
            with engine.begin() as db:
                db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
                if not db.scalar(text("SELECT id FROM roles WHERE tenant_id=:tenant_id AND id=:role_id"), query):
                    raise HTTPException(404, kwargs["errors"][404])
                fields = dict(query, id=str(uuid.uuid4()))
                db.execute(text("""
                    INSERT INTO groups (id, tenant_id, role_id, name, description)
                    VALUES (:id, :tenant_id, :role_id, :name, :description)
                """), fields)
                return fields
        assert kwargs["token_env_var"] == "PLANE_USER_GROUP_DIRECTORY_TOKEN"
        with engine.begin() as db:
            db.execute(text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"), query)
            if kwargs["operation"] == "group-detail":
                from fastapi import HTTPException
                row = db.execute(text("""
                    SELECT id, tenant_id, name, description, role_id FROM groups
                    WHERE tenant_id=:tenant_id AND id=:group_id
                """), query).mappings().one_or_none()
                if row is None:
                    raise HTTPException(404, kwargs["errors"][404])
                return dict(row)
            if kwargs["operation"] == "group-search":
                rows = db.execute(text("""
                    SELECT id, tenant_id, name, description, role_id FROM groups
                    WHERE tenant_id=:tenant_id AND (name ILIKE :term OR description ILIKE :term)
                    ORDER BY name, id
                """), dict(query, term="%" + (query["q"] or "").strip() + "%")).mappings().all()
                start = query["offset"]
                items = [dict(row) for row in rows[start:start + query["limit"]]]
                return dict(query, items=items, total=len(rows))
            if kwargs["operation"] == "group-members":
                rows = db.execute(text("""
                    SELECT u.id AS user_id, u.email, u.first_name, u.last_name, u.is_active,
                           u.role_id, g.id AS group_id, g.name AS group_name
                    FROM user_group_memberships m JOIN users u ON u.id=m.user_id
                    JOIN groups g ON g.id=m.group_id
                    WHERE m.tenant_id=:tenant_id AND m.group_id=:group_id
                """), query).mappings().all()
                return dict(query, items=[dict(row) for row in rows], total=len(rows))
            assert kwargs["operation"] == "user-groups"
            rows = db.execute(text("""
                SELECT g.id, g.tenant_id, g.name, g.description, g.role_id
                FROM user_group_memberships m JOIN groups g ON g.id=m.group_id
                WHERE m.tenant_id=:tenant_id AND m.user_id=:user_id
            """), query).mappings().all()
            return dict(query, items=[dict(row) for row in rows])

    from user_service import group_directory
    monkeypatch.setattr(group_directory, "plane_post", directory)
    monkeypatch.setenv("PLANE_USER_MEMBERSHIP_WRITE_TOKEN", "fixture-write")
    monkeypatch.setattr(membership_changes, "plane_post", post)
    try:
        yield calls
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_add_user_to_group_delegates_event_to_plane(
    http_client, tenant_headers, event_sink, seed, membership_plane
):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "member@example.com",
            "first_name": "M",
            "last_name": "U",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201
    uid = ur.json()["id"]
    gr = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={"name": "g1", "description": None, "role_id": str(seed.ra)},
    )
    assert gr.status_code == 201, gr.text
    gid = gr.json()["id"]
    event_sink.clear()
    ar = await http_client.post(
        f"/api/v1/users/{uid}/groups/{gid}",
        headers=tenant_headers,
    )
    assert ar.status_code == 201, ar.text
    assert not event_sink
    assert membership_plane == [dict(operation="add", user_id=uid, group_id=gid,
                                     tenant_id=str(seed.ta), actor_id="11111111-1111-1111-1111-111111111111")]


@pytest.mark.asyncio
async def test_patch_user_sociacl(http_client, tenant_headers, seed):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "soc@example.com",
            "first_name": "S",
            "last_name": "O",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201
    uid = ur.json()["id"]
    pr = await http_client.patch(
        f"/api/v1/users/{uid}",
        headers=tenant_headers,
        json={
            "sociacl_attributes": {
                "political_view": "unspecified",
                "verification_level": 2,
            }
        },
    )
    assert pr.status_code == 200, pr.text
    assert pr.json()["sociacl_attributes"]["verification_level"] == 2


@pytest.mark.asyncio
@pytest.mark.usefixtures("tenant_directory_plane")
async def test_soft_delete_excludes_from_list(http_client, tenant_headers):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "gone@example.com",
            "first_name": "G",
            "last_name": "One",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201
    uid = ur.json()["id"]
    dr = await http_client.delete(
        f"/api/v1/users/{uid}",
        headers=tenant_headers,
    )
    assert dr.status_code == 204
    lr = await http_client.get("/api/v1/users", headers=tenant_headers)
    assert lr.status_code == 200
    assert all(u["id"] != uid for u in lr.json()["items"])


@pytest.mark.asyncio
async def test_tenant_header_mismatch_returns_403(app, seed, event_sink):
    async def _user() -> AuthMeResponse:
        return AuthMeResponse(
            sub="22222222-2222-2222-2222-222222222222",
            email="x@example.com",
            tenant_id=seed.ta,
            roles=[],
            scopes=[],
        )

    async def _tenant() -> uuid.UUID:
        return seed.ta

    app.dependency_overrides[get_current_user] = _user
    app.dependency_overrides[get_current_tenant] = _tenant

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r = await client.get(
                "/api/v1/users",
                headers={
                    "Authorization": "Bearer t",
                    "X-Tenant-ID": str(seed.tb),
                },
            )
            assert r.status_code == 403
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_current_tenant, None)


@pytest.mark.asyncio
async def test_list_groups_only_current_tenant(
    membership_plane, http_client, tenant_headers, seed, migrated_sync_url
):
    gr = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={"name": "ops", "description": "Ops team", "role_id": str(seed.ra)},
    )
    assert gr.status_code == 201, gr.text
    gid = gr.json()["id"]

    eng = create_engine(migrated_sync_url)
    other_id = uuid.uuid4()
    with eng.begin() as cx:
        cx.execute(
            text(
                "INSERT INTO groups (id, tenant_id, name, description, role_id) "
                "VALUES (:id, :tid, 'other-g', NULL, :rid)"
            ),
            {"id": other_id, "tid": seed.tb, "rid": seed.rb},
        )

    lr = await http_client.get("/api/v1/groups", headers=tenant_headers)
    assert lr.status_code == 200
    body = lr.json()
    names = {g["name"] for g in body["items"]}
    assert "ops" in names
    assert "other-g" not in names
    assert body["total"] >= 1

    one = await http_client.get(f"/api/v1/groups/{gid}", headers=tenant_headers)
    assert one.status_code == 200
    assert one.json()["name"] == "ops"
    assert one.json()["tenant_id"] == str(seed.ta)

    missing = await http_client.get(
        f"/api/v1/groups/{other_id}", headers=tenant_headers
    )
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_list_groups_pagination_and_search(membership_plane, http_client, tenant_headers, seed):
    for i in range(3):
        r = await http_client.post(
            "/api/v1/groups",
            headers=tenant_headers,
            json={
                "name": f"page-g{i}",
                "description": f"desc{i}",
                "role_id": str(seed.ra),
            },
        )
        assert r.status_code == 201, r.text

    r0 = await http_client.get(
        "/api/v1/groups",
        headers=tenant_headers,
        params={"limit": 2, "offset": 0},
    )
    assert r0.status_code == 200
    b0 = r0.json()
    assert b0["total"] >= 3
    assert len(b0["items"]) == 2
    assert b0["limit"] == 2
    assert b0["offset"] == 0

    r1 = await http_client.get(
        "/api/v1/groups",
        headers=tenant_headers,
        params={"q": "page-g1", "limit": 50, "offset": 0},
    )
    assert r1.status_code == 200
    names = {g["name"] for g in r1.json()["items"]}
    assert "page-g1" in names


@pytest.mark.asyncio
async def test_list_organizations_only_current_tenant(
    organization_plane, http_client, tenant_headers, seed, migrated_sync_url
):
    empty = await http_client.get("/api/v1/organizations", headers=tenant_headers)
    assert empty.status_code == 200
    assert empty.json()["items"] == []
    assert empty.json()["total"] == 0

    cr = await http_client.post(
        "/api/v1/organizations",
        headers=tenant_headers,
        json={"legal_name": "Acme LLC"},
    )
    assert cr.status_code == 201, cr.text
    oid = cr.json()["id"]

    eng = create_engine(migrated_sync_url)
    other_id = uuid.uuid4()
    with eng.begin() as cx:
        cx.execute(
            text(
                "INSERT INTO organizations (id, tenant_id, legal_name) "
                "VALUES (:id, :tid, 'Other LLC')"
            ),
            {"id": other_id, "tid": seed.tb},
        )

    lr = await http_client.get("/api/v1/organizations", headers=tenant_headers)
    assert lr.status_code == 200
    names = {o["legal_name"] for o in lr.json()["items"]}
    assert "Acme LLC" in names
    assert "Other LLC" not in names

    one = await http_client.get(
        f"/api/v1/organizations/{oid}", headers=tenant_headers
    )
    assert one.status_code == 200
    assert one.json()["legal_name"] == "Acme LLC"
    assert one.json()["tenant_id"] == str(seed.ta)

    missing = await http_client.get(
        f"/api/v1/organizations/{other_id}", headers=tenant_headers
    )
    assert missing.status_code == 404


@pytest.mark.asyncio
async def test_list_organizations_pagination_and_search(
    organization_plane, http_client, tenant_headers
):
    for i in range(3):
        r = await http_client.post(
            "/api/v1/organizations",
            headers=tenant_headers,
            json={"legal_name": f"Page Org {i}"},
        )
        assert r.status_code == 201, r.text

    r0 = await http_client.get(
        "/api/v1/organizations",
        headers=tenant_headers,
        params={"limit": 2, "offset": 0},
    )
    assert r0.status_code == 200
    b0 = r0.json()
    assert b0["total"] >= 3
    assert len(b0["items"]) == 2

    r1 = await http_client.get(
        "/api/v1/organizations",
        headers=tenant_headers,
        params={"q": "Page Org 1", "limit": 50, "offset": 0},
    )
    assert r1.status_code == 200
    names = {o["legal_name"] for o in r1.json()["items"]}
    assert "Page Org 1" in names


@pytest.mark.asyncio
@pytest.mark.usefixtures("tenant_directory_plane")
async def test_list_users_pagination_and_search(http_client, tenant_headers):
    for i in range(3):
        r = await http_client.post(
            "/api/v1/users",
            headers=tenant_headers,
            json={
                "email": f"page{i}@example.com",
                "first_name": "P",
                "last_name": f"User{i}",
                "gender": "unspecified",
                "is_active": True,
            },
        )
        assert r.status_code == 201, r.text

    r0 = await http_client.get(
        "/api/v1/users",
        headers=tenant_headers,
        params={"limit": 2, "offset": 0},
    )
    assert r0.status_code == 200
    b0 = r0.json()
    assert b0["total"] >= 3
    assert len(b0["items"]) == 2
    counts = await http_client.get("/api/v1/users", headers=tenant_headers, params={"limit": 0})
    assert counts.status_code == 200
    assert counts.json() == {"items": [], "total": b0["total"], "limit": 0, "offset": 0}
    assert b0["limit"] == 2
    assert b0["offset"] == 0

    r1 = await http_client.get(
        "/api/v1/users",
        headers=tenant_headers,
        params={"q": "page1@", "limit": 50, "offset": 0},
    )
    assert r1.status_code == 200
    emails = {u["email"] for u in r1.json()["items"]}
    assert "page1@example.com" in emails


@pytest.mark.asyncio
@pytest.mark.usefixtures("tenant_directory_plane")
async def test_assign_and_remove_user_role(http_client, tenant_headers, seed):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "roleuser@example.com",
            "first_name": "Role",
            "last_name": "User",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201, ur.text
    uid = ur.json()["id"]
    assert ur.json()["role_id"] is None

    assigned = await http_client.patch(
        f"/api/v1/users/{uid}/assign_role",
        headers=tenant_headers,
        json={"role_id": str(seed.ra)},
    )
    assert assigned.status_code == 202, assigned.text
    assert assigned.json()["role_id"] == str(seed.ra)

    listed = await http_client.get("/api/v1/users", headers=tenant_headers)
    assert listed.status_code == 200
    match = next(u for u in listed.json()["items"] if u["id"] == uid)
    assert match["role_id"] == str(seed.ra)

    again = await http_client.patch(
        f"/api/v1/users/{uid}/assign_role",
        headers=tenant_headers,
        json={"role_id": str(seed.ra)},
    )
    assert again.status_code == 409

    missing_role = await http_client.patch(
        f"/api/v1/users/{uid}/assign_role",
        headers=tenant_headers,
        json={"role_id": str(uuid.uuid4())},
    )
    assert missing_role.status_code == 404

    other_role = await http_client.patch(
        f"/api/v1/users/{uid}/assign_role",
        headers=tenant_headers,
        json={"role_id": str(seed.rb)},
    )
    assert other_role.status_code == 404

    removed = await http_client.patch(
        f"/api/v1/users/{uid}/remove_role",
        headers=tenant_headers,
        json={"role_id": str(seed.ra)},
    )
    assert removed.status_code == 202, removed.text
    assert removed.json()["role_id"] is None

    already = await http_client.patch(
        f"/api/v1/users/{uid}/remove_role",
        headers=tenant_headers,
        json={"role_id": str(seed.ra)},
    )
    assert already.status_code == 409

    missing_user = await http_client.patch(
        f"/api/v1/users/{uuid.uuid4()}/assign_role",
        headers=tenant_headers,
        json={"role_id": str(seed.ra)},
    )
    assert missing_user.status_code == 404


@pytest.mark.asyncio
async def test_portal_controls_admin_can_mint_and_invite(
    http_client, tenant_headers
):
    r = await http_client.get("/api/v1/me/portal-controls", headers=tenant_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["org_admin"] is True
    assert body["can_invite_members"] is True
    assert body["can_assign_group"] is True
    assert body["can_mint_keys"] is True
    assert body["can_checkout"] is False
    assert body["can_see_host_status"] is False
    assert body["can_see_leases"] is False
    assert body["can_use_ir_door"] is True
    assert body["can_export_ir_receipts"] is True


@pytest.mark.asyncio
async def test_ir_group_grants_are_separate_on_portal_controls(
    app, http_client, tenant_headers, seed, membership_plane
):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "ir-actor@example.com",
            "first_name": "Ir",
            "last_name": "Door",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201, ur.text
    uid = ur.json()["id"]
    ir_g = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={"name": "ir", "description": "IR door", "role_id": str(seed.ra)},
    )
    assert ir_g.status_code == 201, ir_g.text
    export_g = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={
            "name": "ir_export",
            "description": "IR receipts",
            "role_id": str(seed.ra),
        },
    )
    assert export_g.status_code == 201, export_g.text
    added = await http_client.post(
        f"/api/v1/users/{uid}/groups/{ir_g.json()['id']}",
        headers=tenant_headers,
    )
    assert added.status_code == 201, added.text

    async def _ir_member() -> AuthMeResponse:
        return AuthMeResponse(
            sub="33333333-3333-3333-3333-333333333333",
            email="ir-actor@example.com",
            tenant_id=seed.ta,
            roles=["user"],
            groups=[],
            scopes=[],
        )

    app.dependency_overrides[get_current_user] = _ir_member
    try:
        door_only = await http_client.get(
            "/api/v1/me/portal-controls", headers=tenant_headers
        )
        assert door_only.status_code == 200, door_only.text
        body = door_only.json()
        assert body["can_use_ir_door"] is True
        assert body["can_export_ir_receipts"] is False
        assert body["org_admin"] is False
    finally:
        async def _admin() -> AuthMeResponse:
            return AuthMeResponse(
                sub="11111111-1111-1111-1111-111111111111",
                email="actor@example.com",
                tenant_id=seed.ta,
                roles=["admin"],
                scopes=[],
            )

        app.dependency_overrides[get_current_user] = _admin

    export_add = await http_client.post(
        f"/api/v1/users/{uid}/groups/{export_g.json()['id']}",
        headers=tenant_headers,
    )
    assert export_add.status_code == 201, export_add.text
    revoke_door = await http_client.delete(
        f"/api/v1/users/{uid}/groups/{ir_g.json()['id']}",
        headers=tenant_headers,
    )
    assert revoke_door.status_code == 204, revoke_door.text

    app.dependency_overrides[get_current_user] = _ir_member
    try:
        export_only = await http_client.get(
            "/api/v1/me/portal-controls", headers=tenant_headers
        )
        assert export_only.status_code == 200, export_only.text
        body = export_only.json()
        assert body["can_use_ir_door"] is False
        assert body["can_export_ir_receipts"] is True
    finally:
        async def _admin() -> AuthMeResponse:
            return AuthMeResponse(
                sub="11111111-1111-1111-1111-111111111111",
                email="actor@example.com",
                tenant_id=seed.ta,
                roles=["admin"],
                scopes=[],
            )

        app.dependency_overrides[get_current_user] = _admin


@pytest.mark.asyncio
async def test_group_members_list_and_remove(
    http_client, tenant_headers, event_sink, seed, membership_plane
):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "renter@example.com",
            "first_name": "R",
            "last_name": "Enter",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201
    uid = ur.json()["id"]
    gr = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={"name": "renter", "description": "Renter group", "role_id": str(seed.ra)},
    )
    assert gr.status_code == 201, gr.text
    gid = gr.json()["id"]
    added = await http_client.post(
        f"/api/v1/users/{uid}/groups/{gid}",
        headers=tenant_headers,
    )
    assert added.status_code == 201, added.text

    listed = await http_client.get(
        f"/api/v1/groups/{gid}/members",
        headers=tenant_headers,
    )
    assert listed.status_code == 200, listed.text
    emails = {m["email"] for m in listed.json()["items"]}
    assert "renter@example.com" in emails

    mine = await http_client.get(
        f"/api/v1/users/{uid}/groups",
        headers=tenant_headers,
    )
    assert mine.status_code == 200, mine.text
    assert {g["name"] for g in mine.json()["items"]} == {"renter"}

    event_sink.clear()
    removed = await http_client.delete(
        f"/api/v1/users/{uid}/groups/{gid}",
        headers=tenant_headers,
    )
    assert removed.status_code == 204, removed.text
    assert not event_sink
    assert [call["operation"] for call in membership_plane] == ["add", "remove"]

    empty = await http_client.get(
        f"/api/v1/groups/{gid}/members",
        headers=tenant_headers,
    )
    assert empty.json()["items"] == []


@pytest.mark.asyncio
async def test_invite_and_assign_forbidden_without_org_admin(
    membership_plane, app, http_client, tenant_headers, seed
):
    ur = await http_client.post(
        "/api/v1/users",
        headers=tenant_headers,
        json={
            "email": "guest-actor-target@example.com",
            "first_name": "G",
            "last_name": "T",
            "gender": "unspecified",
            "is_active": True,
        },
    )
    assert ur.status_code == 201
    uid = ur.json()["id"]
    gr = await http_client.post(
        "/api/v1/groups",
        headers=tenant_headers,
        json={"name": "host", "description": None, "role_id": str(seed.ra)},
    )
    assert gr.status_code == 201
    gid = gr.json()["id"]

    async def _guest() -> AuthMeResponse:
        return AuthMeResponse(
            sub="22222222-2222-2222-2222-222222222222",
            email="guest@example.com",
            tenant_id=seed.ta,
            roles=["guest"],
            groups=[],
            scopes=[],
        )

    app.dependency_overrides[get_current_user] = _guest
    try:
        denied = await http_client.post(
            f"/api/v1/users/{uid}/groups/{gid}",
            headers=tenant_headers,
        )
        assert denied.status_code == 403
        controls = await http_client.get(
            "/api/v1/me/portal-controls", headers=tenant_headers
        )
        assert controls.status_code == 200
        body = controls.json()
        assert body["org_admin"] is False
        assert body["can_mint_keys"] is False
        assert body["can_checkout"] is False
        assert body["can_see_host_status"] is False
        assert body["can_use_ir_door"] is False
        assert body["can_export_ir_receipts"] is False
        invite = await http_client.post(
            "/api/v1/users",
            headers=tenant_headers,
            json={
                "email": "guest-invite@example.com",
                "first_name": "No",
                "last_name": "Invite",
                "gender": "unspecified",
                "is_active": True,
            },
        )
        assert invite.status_code == 403
    finally:
        async def _admin() -> AuthMeResponse:
            return AuthMeResponse(
                sub="11111111-1111-1111-1111-111111111111",
                email="actor@example.com",
                tenant_id=seed.ta,
                roles=["admin"],
                scopes=[],
            )

        app.dependency_overrides[get_current_user] = _admin


@pytest.mark.asyncio
async def test_org_admin_links_only_the_idp_org_they_administer(
    app, http_client, tenant_headers, seed, organization_plane, monkeypatch
):
    from auth_service.claims import ENTRA_GLOBAL_ADMIN_WID

    created = await http_client.post(
        "/api/v1/organizations",
        headers=tenant_headers,
        json={"legal_name": "Acme Enterprise"},
    )
    assert created.status_code == 201, created.text
    org_id = created.json()["id"]
    tenant = "11111111-2222-4333-8444-555555555555"

    from fastapi import HTTPException
    from user_service import organization_links

    linked_rows = []

    async def provider_request(query, caller, **kwargs):
        op = kwargs["operation"]
        assert query["tenant_id"] == str(seed.ta)
        if op in ("organization-idp/link", "organization-idp/unlink"):
            assert kwargs["token_env_var"] == "PLANE_USER_IDP_WRITE_TOKEN"
        else:
            assert kwargs["token_env_var"] == "PLANE_USER_IDP_READ_TOKEN"
        if op != "organization-idp/match":
            assert query["organization_id"] == org_id
        if op == "organization-idp/link":
            assert query["external_key"] == tenant
            assert query["linked_by_sub"] == "11111111-1111-1111-1111-111111111111"
            if linked_rows:
                raise HTTPException(409, kwargs["errors"][409])
            linked_rows.append(dict(id=str(uuid.uuid4()), tenant_id=str(seed.ta), organization_id=org_id,
                                    external_key=tenant, provider="microsoft"))
            return linked_rows[0]
        if op == "organization-idp/list":
            return dict(query, items=linked_rows)
        if op == "organization-idp/match":
            if not linked_rows:
                raise HTTPException(404, kwargs["errors"][404])
            return linked_rows[0]
        assert op == "organization-idp/unlink"
        removed = linked_rows.pop()
        assert removed["id"] == query["link_id"]
        return query

    monkeypatch.setattr(organization_links, "plane_post", provider_request)

    async def _admin() -> AuthMeResponse:
        return AuthMeResponse(
            sub="11111111-1111-1111-1111-111111111111",
            email="actor@example.com",
            tenant_id=seed.ta,
            roles=["admin"],
            scopes=[],
            idp_provider="microsoft",
            idp_org=tenant,
            idp_wids=[ENTRA_GLOBAL_ADMIN_WID],
            idp_account="organization",
        )

    app.dependency_overrides[get_current_user] = _admin
    denied = await http_client.post(
        f"/api/v1/organizations/{org_id}/idp-links",
        headers=tenant_headers,
        json={"provider": "microsoft", "external_key": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"},
    )
    assert denied.status_code == 403
    linked = await http_client.post(
        f"/api/v1/organizations/{org_id}/idp-links",
        headers=tenant_headers,
        json={"provider": "microsoft", "external_key": tenant.upper()},
    )
    assert linked.status_code == 201, linked.text
    body = linked.json()
    assert body["external_key"] == tenant
    again = await http_client.post(
        f"/api/v1/organizations/{org_id}/idp-links",
        headers=tenant_headers,
        json={"provider": "microsoft", "external_key": tenant},
    )
    assert again.status_code == 409
    listed = await http_client.get(
        f"/api/v1/organizations/{org_id}/idp-links",
        headers=tenant_headers,
    )
    assert listed.status_code == 200
    assert listed.json()["items"][0]["provider"] == "microsoft"
    matched = await http_client.get("/api/v1/organizations/idp-match", headers=tenant_headers)
    assert matched.status_code == 200
    assert matched.json()["organization_id"] == org_id
    removed = await http_client.delete(
        f"/api/v1/organizations/{org_id}/idp-links/{body['id']}",
        headers=tenant_headers,
    )
    assert removed.status_code == 204
    assert (await http_client.get("/api/v1/organizations/idp-match", headers=tenant_headers)).status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["assign_role", "remove_role"])
@pytest.mark.usefixtures("tenant_directory_plane")
async def test_tenant_member_cannot_manage_own_role(http_client, tenant_headers, seed, app, operation):
    created = await http_client.post("/api/v1/users", headers=tenant_headers, json={
        "email": f"escalation-{operation}@example.com", "first_name": "Tenant", "last_name": "Member",
    })
    assert created.status_code == 201
    uid = created.json()["id"]
    if operation == "remove_role":
        assert (await http_client.patch(f"/api/v1/users/{uid}/assign_role", headers=tenant_headers,
            json={"role_id": str(seed.ra)})).status_code == 202
    async def member():
        return AuthMeResponse(sub=uid, email=f"escalation-{operation}@example.com",
            tenant_id=seed.ta, roles=["renter"], scopes=[])
    app.dependency_overrides[get_current_user] = member
    result = await http_client.patch(f"/api/v1/users/{uid}/{operation}", headers=tenant_headers,
        json={"role_id": str(seed.ra)})
    assert result.status_code == 403
    listed = await http_client.get("/api/v1/users", headers=tenant_headers)
    current = next(user for user in listed.json()["items"] if user["id"] == uid)
    assert current["role_id"] == (str(seed.ra) if operation == "remove_role" else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("lost_authority", ["inactive", "deleted", "role_removed", "roleless"])
async def test_cached_admin_claim_cannot_restore_lost_durable_authority(http_client, tenant_headers, seed, migrated_sync_url, lost_authority):
    eng = create_engine(migrated_sync_url)
    with eng.begin() as connection:
        if lost_authority == "inactive":
            change = "is_active = false"
        elif lost_authority == "deleted":
            change = "deleted_at = now()"
        else:
            change = "role_id = NULL"
        connection.execute(text(f"UPDATE users SET {change} WHERE tenant_id = :tenant AND keycloak_sub = :sub"),
            {"tenant": seed.ta, "sub": "11111111-1111-1111-1111-111111111111"})
    for operation in ["assign_role", "remove_role"]:
        result = await http_client.patch(f"/api/v1/users/{uuid.uuid4()}/{operation}",
            headers=tenant_headers, json={"role_id": str(seed.ra)})
        assert result.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("lost_authority", ["inactive", "deleted", "role_removed"])
async def test_stale_admin_cannot_create_groups_or_mutate_membership(http_client, tenant_headers, seed, migrated_sync_url, lost_authority):
    eng = create_engine(migrated_sync_url)
    with eng.begin() as connection:
        change = {"inactive": "is_active=false", "deleted": "deleted_at=now()", "role_removed": "role_id=NULL"}[lost_authority]
        connection.execute(text(f"UPDATE users SET {change} WHERE tenant_id=:tenant AND keycloak_sub=:sub"),
            {"tenant": seed.ta, "sub": "11111111-1111-1111-1111-111111111111"})
    assert (await http_client.post("/api/v1/groups", headers=tenant_headers,
        json={"name": "admin", "description": None, "role_id": str(seed.ra)})).status_code == 403
    path = f"/api/v1/users/{uuid.uuid4()}/groups/{uuid.uuid4()}"
    assert (await http_client.post(path, headers=tenant_headers)).status_code == 403
    assert (await http_client.delete(path, headers=tenant_headers)).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("foreign", [False, True])
async def test_create_group_rejects_unavailable_role(membership_plane, http_client, tenant_headers, seed, foreign, migrated_sync_url):
    engine = create_engine(migrated_sync_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("UPDATE users SET is_active=true, deleted_at=NULL, role_id=(SELECT id FROM roles WHERE tenant_id=:tenant AND name='admin' LIMIT 1) WHERE tenant_id=:tenant AND keycloak_sub=:sub"), {"tenant": seed.ta, "sub": "11111111-1111-1111-1111-111111111111"})
    finally:
        engine.dispose()
    response = await http_client.post("/api/v1/groups", headers=tenant_headers,
        json={"name": uuid.uuid4().hex, "description": "invalid role",
              "role_id": str(seed.rb if foreign else uuid.uuid4())})
    assert response.status_code == 404, response.text
    assert response.json()["detail"] == "Role not found"


@pytest.mark.asyncio
@pytest.mark.parametrize("foreign", [False, True])
async def test_operator_role_rejects_unavailable_role_without_mutation(
    http_client, tenant_headers, seed, migrated_sync_url, monkeypatch, foreign
):
    from user_service.interfaces.api import operator_routes
    # Console/support authentication is covered by the operator HTTP gate suite.
    monkeypatch.setattr(operator_routes, "require_support", lambda request: {
        "tenant_id": str(seed.ta), "sub": "operator-role-test",
    })
    from fastapi import HTTPException
    from user_service import operator_directory

    requested = str(seed.rb if foreign else uuid.uuid4())
    user_id = uuid.uuid4()

    monkeypatch.setattr(operator_routes, "_bearer", lambda request: "tenant-session")
    async def reject_role(query, caller, **kwargs):
        assert kwargs["operator_session"] == "tenant-session"
        assert kwargs["operation"] == "operator/role"
        assert query == dict(tenant_id=str(seed.ta), user_id=str(user_id),
                             role_id=requested, reason="test invalid role refusal")
        raise HTTPException(409, kwargs["errors"][409])

    monkeypatch.setattr(operator_directory, "plane_post", reject_role)
    engine = create_engine(migrated_sync_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id, tenant_id, email, first_name, last_name, gender, is_active, role_id) VALUES (:id, :tenant, :email, 'Role', 'Target', 'unspecified', true, :role)"),
                {"id": user_id, "tenant": seed.ta, "email": f"{user_id}@example.com", "role": seed.ra})
        response = await http_client.post(f"/api/v1/operator/users/{user_id}/role",
            headers=tenant_headers, json={"role_id": requested,
                                         "reason": "test invalid role refusal"})
        assert response.status_code == 404, response.text
        assert response.json()["detail"] == "Role not found"
        with engine.connect() as connection:
            assert connection.scalar(text("SELECT role_id FROM users WHERE id=:id AND tenant_id=:tenant"),
                {"id": user_id, "tenant": seed.ta}) == seed.ra
    finally:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM users WHERE id=:id AND tenant_id=:tenant"),
                {"id": user_id, "tenant": seed.ta})
        engine.dispose()
