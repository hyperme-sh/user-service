from uuid import uuid4

from fastapi import HTTPException
import httpx
import pytest

from user_service.operator_history import read


@pytest.mark.asyncio
async def test_audit_scope_and_pagination(monkeypatch):
    tenant = uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_OPERATOR_AUDIT_TOKEN", "audit-read")
    replies = []

    def handle(request):
        assert request.url.path == "/api/v1/hypermesh/internal/user/operator/audit"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert request.headers["X-Operator-Session"] == "signed"
        assert request.headers["Authorization"] == "Bearer audit-read"
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    row = dict(id=str(uuid4()), tenant_id=str(tenant), action="role", actor="operator",
               target_kind="user", target_id=str(uuid4()), reason="support",
               created_at="2026-01-01T00:00:00+00:00", detail={})
    page = dict(items=[row], limit=1, offset=2)
    data = dict(page, tenant_id=str(tenant))
    replies.append(httpx.Response(200, json=data))
    assert await read(tenant, "signed", 1, 2) == page
    for changes in (dict(limit=True), dict(offset=0), dict(items=[row, row]),
                    dict(tenant_id=str(uuid4())), dict(items=[dict(row, tenant_id=str(uuid4()))])):
        replies.append(httpx.Response(200, json=dict(data, **changes)))
        with pytest.raises(HTTPException) as exc:
            await read(tenant, "signed", 1, 2)
        assert exc.value.status_code == 503
    replies.append(httpx.Response(403))
    with pytest.raises(HTTPException) as exc:
        await read(tenant, "signed", 1, 2)
    assert exc.value.status_code == 403
