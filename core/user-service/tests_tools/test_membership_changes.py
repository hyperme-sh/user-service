import json
from uuid import uuid4

from fastapi import HTTPException
import httpx
import pytest

from user_service.membership_changes import change_membership


@pytest.mark.asyncio
async def test_membership_write_is_scoped_and_never_retried(monkeypatch):
    tenant, user, group, actor, membership = [uuid4() for _ in range(5)]
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_MEMBERSHIP_TOKEN", "read")
    monkeypatch.setenv("PLANE_USER_MEMBERSHIP_WRITE_TOKEN", "write")
    calls = []
    replies = []

    def handle(request):
        calls.append(request)
        assert request.method == "POST"
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/group-membership/change"
        assert request.headers["Authorization"] == "Bearer write"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    for operation in ("add", "remove"):
        replies.append(httpx.Response(200, json={"id": str(membership)}))
        assert await change_membership(operation, tenant, user, group, actor) == {"id": str(membership)}
        assert json.loads(calls[-1].content) == dict(
            operation=operation, tenant_id=str(tenant), user_id=str(user), group_id=str(group), actor_id=str(actor)
        )
    for reply, status in [(httpx.Response(409), 409), (httpx.Response(404), 404),
                          (httpx.Response(307), 503), (httpx.Response(403), 503),
                          (httpx.Response(200, json={"id": "bad"}), 503),
                          (httpx.Response(200, json={"id": str(membership), "extra": 1}), 503)]:
        replies.append(reply)
        count = len(calls)
        with pytest.raises(HTTPException) as exc:
            await change_membership("add", tenant, user, group, None)
        assert exc.value.status_code == status and len(calls) == count + 1
    count = len(calls)
    for value in ("", "read"):
        monkeypatch.setenv("PLANE_USER_MEMBERSHIP_WRITE_TOKEN", value)
        with pytest.raises(HTTPException) as exc:
            await change_membership("remove", tenant, user, group, actor)
        assert exc.value.status_code == 503
    assert len(calls) == count
