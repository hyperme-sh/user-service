"""Exercise Auth's private membership command without a session factory."""
from uuid import uuid4

from fastapi import FastAPI, HTTPException
import httpx
import pytest

from user_service import plane_host_bans, tenant_directory
from user_service.identity_api import router


@pytest.mark.parametrize("failure", [None, "profile", "ban", "wrong-request"])
async def test_session_member_without_database(monkeypatch, failure):
    app = FastAPI()
    app.include_router(router)
    monkeypatch.delenv("USER_SCOPED_AUTHORITY_REQUIRED", raising=False)
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", "fixture-owner")
    tenant, user = str(uuid4()), str(uuid4())
    body = dict(subject="opaque-subject", tenant_id=tenant)
    headers = {"Authorization": "Bearer fixture-owner"}
    calls = []

    async def post(query, caller, **kwargs):
        assert caller == headers["Authorization"]
        calls.append(kwargs["operation"])
        if kwargs["operation"] == "tenant-profile":
            assert query == body
            if failure == "profile":
                raise HTTPException(503, "Unavailable")
            return dict(query, user=dict(id=user, tenant_id=tenant, email="me@example.invalid",
                        first_name="Test", last_name="User", gender="unspecified", is_active=True,
                        deleted_at=None, role_id=None, sociacl_attributes=None))
        assert query["users"] == [user] and query["tenant_id"] == tenant
        if failure == "ban":
            raise HTTPException(503, "Unavailable")
        request_id = str(uuid4()) if failure == "wrong-request" else query["request_id"]
        return dict(tenant_id=tenant, request_id=request_id, banned=False)

    monkeypatch.setattr(tenant_directory, "plane_post", post)
    monkeypatch.setattr(plane_host_bans, "plane_post", post)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://owner.test") as client:
        reply = await client.post("/internal/identity/session-member", json=body, headers=headers)
    assert calls == (["tenant-profile"] if failure == "profile" else ["tenant-profile", "active-ban"])
    if failure:
        assert reply.status_code == 503
    else:
        assert reply.status_code == 200 and reply.json() == {"user_id": user}


@pytest.mark.parametrize("content,status", [
    (b'{"detail":"Directory tenant unavailable"}', 200),
    (b'{"detail":"Service credential required"}', 503),
    (b'{"detail":"Directory tenant mismatch"}', 503),
    (b'{"detail":"other","detail":"Directory tenant unavailable"}', 503),
    (b'{"detail":"Directory tenant unavailable"}' + b' ' * 1024, 503),
    (b'not JSON', 503),
])
async def test_profile_denial_through_transport(monkeypatch, caplog, content, status):
    app = FastAPI()
    app.include_router(router)
    monkeypatch.delenv("USER_SCOPED_AUTHORITY_REQUIRED", raising=False)
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", "fixture-owner")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_TENANT_DIRECTORY_TOKEN", "fixture-directory")
    original = httpx.AsyncClient

    def handle(request):
        assert request.url.path.endswith("/user/tenant-profile")
        assert request.headers["authorization"] == "Bearer fixture-directory"
        return httpx.Response(403, content=content)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    async with original(transport=httpx.ASGITransport(app), base_url="http://owner.test") as client:
        reply = await client.post("/internal/identity/session-member",
                                  json=dict(subject="verified", tenant_id=str(uuid4())),
                                  headers={"Authorization": "Bearer fixture-owner"})
    assert reply.status_code == status
    if status == 200:
        assert reply.json() is None
    if b"Service credential required" in content:
        assert "PLANE_USER_TENANT_DIRECTORY_TOKEN" in caplog.text
        assert "fixture-directory" not in caplog.text
