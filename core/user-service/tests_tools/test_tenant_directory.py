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
