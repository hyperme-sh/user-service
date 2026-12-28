import json
from uuid import uuid4

from fastapi import HTTPException
import httpx
from pydantic import BaseModel
import pytest

from user_service.operator_directory import edit


class Membership(BaseModel):
    group_name: str = "staff"
    op: str = "add"
    reason: str = "support case"


@pytest.mark.asyncio
async def test_operator_edit_response_scope_and_errors(monkeypatch):
    tenant, user = uuid4(), uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_OPERATOR_EDIT_TOKEN", "operator")
    replies = []
    calls = []

    def handle(request):
        assert request.url.path == "/api/v1/hypermesh/internal/user/operator/membership"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert request.headers["Authorization"] == "Bearer operator"
        assert request.headers["X-Operator-Session"] == "admin"
        calls.append(json.loads(request.content))
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    response = dict(user_id=str(user), group="staff", op="add")
    scoped = dict(response, tenant_id=str(tenant))
    replies.append(httpx.Response(200, json=scoped))
    result = await edit(tenant, "admin", user, Membership(), operation="membership")
    assert result == response
    assert calls == [dict(tenant_id=str(tenant), user_id=str(user), **Membership().model_dump())]
    for reply, status in [(httpx.Response(403), 403), (httpx.Response(404), 404),
                          (httpx.Response(409), 404), (httpx.Response(500), 503),
                          (httpx.Response(200, json=dict(scoped, tenant_id=str(uuid4()))), 503),
                          (httpx.Response(200, json=dict(scoped, op="remove")), 503)]:
        replies.append(reply)
        with pytest.raises(HTTPException) as exc:
            await edit(tenant, "admin", user, Membership(), operation="membership")
        assert exc.value.status_code == status
    with pytest.raises(HTTPException) as exc:
        await edit(tenant, "", user, Membership(), operation="membership")
    assert exc.value.status_code == 403
    assert len(calls) == 7
