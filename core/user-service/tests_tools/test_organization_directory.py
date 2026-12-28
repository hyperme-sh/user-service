import json
from uuid import uuid4

from fastapi import HTTPException
import httpx
import pytest

from user_service.organization_directory import detail, search


@pytest.mark.asyncio
async def test_directory_transport_and_scope(monkeypatch):
    tenant, org = uuid4(), uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_ORG_DIRECTORY_TOKEN", "directory")
    replies = []
    calls = []

    def handle(request):
        assert request.headers["Authorization"] == "Bearer directory"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        calls.append((request.url.path, json.loads(request.content)))
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    row = dict(id=str(org), tenant_id=str(tenant), legal_name="Acme")
    replies.append(httpx.Response(200, json=row))
    assert (await detail(tenant, org)).id == org
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/organization-detail",
                         dict(tenant_id=str(tenant), organization_id=str(org)))
    for response, expected in [(httpx.Response(404), 404), (httpx.Response(403), 503),
                               (httpx.Response(200, json=dict(row, id=str(uuid4()))), 503)]:
        replies.append(response)
        with pytest.raises(HTTPException) as exc:
            await detail(tenant, org)
        assert exc.value.status_code == expected
    query = dict(tenant_id=str(tenant), limit=2, offset=1, q="Ac")
    page = dict(query, total=2, items=[row])
    replies.append(httpx.Response(200, json=page))
    assert (await search(tenant, 2, 1, "Ac")).items[0].id == org
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/organization-search", query)
    for change in [dict(q=None), dict(limit=3), dict(offset=0), dict(total=-1), dict(items=[]),
                   dict(items=[row, row], total=3), dict(items=[dict(row, tenant_id=str(uuid4()))])]:
        replies.append(httpx.Response(200, json={**page, **change}))
        with pytest.raises(HTTPException) as exc:
            await search(tenant, 2, 1, "Ac")
        assert exc.value.status_code == 503
