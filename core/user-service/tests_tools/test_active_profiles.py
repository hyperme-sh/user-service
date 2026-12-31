import json
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from user_service.tenant_directory import active_profiles


@pytest.mark.asyncio
async def test_one_bounded_request(monkeypatch):
    tenants = [uuid4() for _ in range(128)]
    query = dict(tenant_ids=list(map(str, tenants)), subject="member")
    calls = []
    responses = [dict(query, active=[True] + [False] * 127),
                 dict(query, active=[False]), dict(query, active=[1] * 128),
                 dict(query, active=[True] * 128, subject="other"),
                 dict(query, active=[True] * 128, tenant_ids=query["tenant_ids"][::-1])]

    def handle(request):
        calls.append(request)
        assert request.url.path.endswith("/user/tenant-profiles")
        assert request.headers["X-Tenant-IDs"] == ",".join(query["tenant_ids"])
        assert "X-Tenant-ID" not in request.headers
        assert json.loads(request.content) == query
        return httpx.Response(200, json=responses.pop(0))

    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_TENANT_DIRECTORY_TOKEN", "directory")
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    assert await active_profiles([], "member") == set()
    with pytest.raises(HTTPException) as exc:
        await active_profiles(tenants + [uuid4()], "member")
    assert exc.value.status_code == 503 and not calls
    assert await active_profiles(tenants, "member") == {tenants[0]}
    assert len(calls) == 1
    for _ in range(4):
        with pytest.raises(HTTPException) as exc:
            await active_profiles(tenants, "member")
        assert exc.value.status_code == 503
