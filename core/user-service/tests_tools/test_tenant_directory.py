import json
from uuid import uuid4

from fastapi import HTTPException
import httpx
import pytest

from user_service.tenant_directory import list_users


@pytest.mark.asyncio
async def test_tenant_users(monkeypatch):
    tenant = uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_TENANT_DIRECTORY_TOKEN", "directory")
    query = dict(tenant_id=str(tenant), limit=2, offset=1, q="Name")
    row = dict(id=str(uuid4()), tenant_id=str(tenant), first_name="Name", last_name="B",
               email="a@example.org", gender="unknown", deleted_at=None, is_active=False,
               sociacl_attributes={"region": "test"}, role_id=None)
    page = dict(query, total=2, items=[row])
    replies = [httpx.Response(200, json=page)]

    def handle(request):
        assert request.method == "POST"
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/tenant-users"
        assert request.headers["Authorization"] == "Bearer directory"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert json.loads(request.content) == query
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    result = await list_users(tenant, 2, 1, "Name")
    assert result.model_dump(mode="json") == dict(items=[row], total=2, offset=1, limit=2)
    for change in (dict(tenant_id=str(uuid4())), dict(q=None), dict(total=True), dict(offset=0),
                   dict(items=[]), dict(items=[row, row], total=3), dict(items=[dict(row, is_active=1)]),
                   dict(items=[dict(row, tenant_id=str(uuid4()))]), dict(items=[dict(row, password="private")]),
                   dict(items=[dict(row, deleted_at="2026-01-01T00:00:00Z")])):
        replies.append(httpx.Response(200, json={**page, **change}))
        with pytest.raises(HTTPException) as error:
            await list_users(tenant, 2, 1, "Name")
        assert error.value.status_code == 503
    query.update(limit=0)
    replies.append(httpx.Response(200, json=dict(query, items=[], total=2)))
    assert (await list_users(tenant, 0, 1, "Name")).total == 2
    replies.append(httpx.Response(403))
    with pytest.raises(HTTPException) as error:
        await list_users(tenant, 0, 1, "Name")
    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_role_change_binding(monkeypatch):
    from user_service.tenant_directory import change_role

    tenant, user, role = uuid4(), uuid4(), uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_TENANT_ROLE_TOKEN", "role-write")
    query = dict(tenant_id=str(tenant), user_id=str(user), role_id=str(role), operation="assign")
    row = dict(id=str(user), tenant_id=str(tenant), first_name="A", last_name="B", email="a@example.org",
               gender="unknown", deleted_at=None, is_active=True, sociacl_attributes=None, role_id=str(role))
    replies = [httpx.Response(200, json=dict(query, user=row))]

    def handle(request):
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/tenant-role"
        assert request.headers["Authorization"] == "Bearer role-write"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert json.loads(request.content) == query
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    assert (await change_role(tenant, user, role, "assign")).role_id == role
    for change in (dict(operation="remove"), dict(role_id=str(uuid4())), dict(user=dict(row, role_id=None)),
                   dict(user=dict(row, id=str(uuid4()))), dict(user=dict(row, tenant_id=str(uuid4())))):
        replies.append(httpx.Response(200, json={**query, "user": row, **change}))
        with pytest.raises(HTTPException) as error:
            await change_role(tenant, user, role, "assign")
        assert error.value.status_code == 503
    for status, expected in ((404, 404), (424, 404), (409, 409), (403, 503)):
        replies.append(httpx.Response(status))
        with pytest.raises(HTTPException) as error:
            await change_role(tenant, user, role, "assign")
        assert error.value.status_code == expected
    query["operation"] = "remove"
    replies.append(httpx.Response(200, json=dict(query, user=dict(row, role_id=None))))
    assert (await change_role(tenant, user, role, "remove")).role_id is None


@pytest.mark.asyncio
async def test_profile_binding(monkeypatch):
    from user_service.tenant_directory import profile

    tenant = uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_TENANT_DIRECTORY_TOKEN", "directory")
    query = dict(tenant_id=str(tenant), subject="issuer-subject")
    row = dict(id=str(uuid4()), tenant_id=str(tenant), first_name="A", last_name="B", email="a@example.org",
               gender="unknown", deleted_at=None, is_active=True, sociacl_attributes=None, role_id=None)
    replies = [httpx.Response(200, json=dict(query, user=row))]

    def handle(request):
        assert request.method == "POST"
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/tenant-profile"
        assert request.headers["Authorization"] == "Bearer directory"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert json.loads(request.content) == query
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    assert (await profile(tenant, query["subject"])).model_dump(mode="json") == row
    for change in (dict(subject="other"), dict(tenant_id=str(uuid4())), dict(user=dict(row, is_active=False)),
                   dict(user=dict(row, tenant_id=str(uuid4()))), dict(user=dict(row, password="private"))):
        replies.append(httpx.Response(200, json={**query, "user": row, **change}))
        with pytest.raises(HTTPException) as error:
            await profile(tenant, query["subject"])
        assert error.value.status_code == 503
    for reply, status in [(httpx.Response(200, json=dict(query, user=None)), 404),
                          (httpx.Response(403, json={"detail": "Directory tenant unavailable"}), 403),
                          (httpx.Response(403), 503), (httpx.Response(404), 503)]:
        replies.append(reply)
        with pytest.raises(HTTPException) as error:
            await profile(tenant, query["subject"])
        assert error.value.status_code == status
