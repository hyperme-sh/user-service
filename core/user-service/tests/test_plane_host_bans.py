import json
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from user_service.plane_startup import create_app

PATH = "/api/v1/internal/host-authority"


@pytest.fixture
def staged(monkeypatch, tmp_path):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE", "HYPERMESH_PLANE_URL"):
        monkeypatch.delenv(name, raising=False)
    key = tmp_path / "host"
    key.write_text("a" * 64)
    monkeypatch.setenv("HOST_IDENTITY_OWNER_TOKEN_FILE", str(key))
    monkeypatch.setenv("PLANE_USER_BANS_TOKEN", "unit-bans")
    monkeypatch.setenv("PLANE_SERVICE_URL", "https://plane.invalid")
    query = dict(tenant_id=str(uuid4()), request_id=str(uuid4()), operation="bans", groups=[str(uuid4())])
    headers = {"Authorization": "Bearer " + key.read_text(), "X-Tenant-ID": query["tenant_id"]}
    seen = []
    replies = []

    def plane(request):
        seen.append(request)
        assert request.method == "POST"
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/active-ban"
        assert request.headers["Authorization"] == "Bearer unit-bans"
        assert request.headers["X-Tenant-ID"] == query["tenant_id"]
        assert json.loads(request.content) == {**{k: v for k, v in query.items() if k != "operation"},
                                              "users": [], "devices": []}
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(plane), **kw))
    with TestClient(create_app()) as client:
        yield SimpleNamespace(client=client, query=query, headers=headers, replies=replies, seen=seen)


@pytest.mark.parametrize("banned", [True, False])
def test_bound_host_ban(staged, banned):
    s = staged
    s.replies.append(httpx.Response(200, json=dict(tenant_id=s.query["tenant_id"],
                                                  request_id=s.query["request_id"], banned=banned)))
    result = s.client.post(PATH, headers=s.headers, json=s.query)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    assert result.json()["banned"] is banned
    assert result.json()["request_id"] == s.query["request_id"]


def test_no_default_allow_or_retry(staged):
    s = staged
    valid = dict(tenant_id=s.query["tenant_id"], request_id=s.query["request_id"], banned=False)
    for response in (httpx.Response(503), httpx.Response(307), httpx.Response(200, content=b" " * 1025),
                     httpx.Response(200, json=dict(valid, tenant_id=str(uuid4()))),
                     httpx.Response(200, json=dict(valid, request_id=str(uuid4()))),
                     httpx.Response(200, json=dict(valid, banned=0)),
                     httpx.Response(200, content=json.dumps(valid)[:-1] + ', "banned": false}')):
        s.replies.append(response)
        result = s.client.post(PATH, headers=s.headers, json=s.query)
        assert result.status_code == 503
        assert result.headers["cache-control"] == "no-store"


def test_invalid_scope_and_credentials_stop_before_plane(staged, monkeypatch):
    s = staged
    assert s.client.post(PATH, json=s.query).status_code == 401
    duplicate = list(s.headers.items()) + [("X-Tenant-ID", s.query["tenant_id"])]
    assert s.client.post(PATH, headers=duplicate, json=s.query).status_code == 403
    assert s.client.post(PATH, headers=s.headers, json=dict(s.query, groups=["x"]*17)).status_code == 422
    for token in ("", "a" * 64):
        monkeypatch.setenv("PLANE_USER_BANS_TOKEN", token)
        assert s.client.post(PATH, headers=s.headers, json=s.query).status_code == 503
    assert not s.seen
