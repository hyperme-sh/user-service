import json
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from user_service.plane_startup import create_app

PATH = "/api/v1/operator/bans"


@pytest.fixture
def staged(monkeypatch):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE", "PLANE_SERVICE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_BAN_WRITE_TOKEN", "write-test")
    monkeypatch.setenv("PLANE_USER_BANS_TOKEN", "lookup-test")
    tenant = str(uuid4())
    body = dict(subject_id=str(uuid4()), subject_kind="group", subject_label=None, reason="test")
    row = dict(body, tenant_id=tenant, id=str(uuid4()), created_by="operator",
               created_at="2026-01-01T00:00:00Z", lifted_at=None, lifted_by=None, lift_reason=None)
    replies = []
    seen = []

    def plane(request):
        assert request.headers["authorization"] == "Bearer write-test"
        assert request.headers["x-operator-session"] == "test.session.jwt"
        assert request.headers["x-tenant-id"] == tenant
        assert request.method == "POST"
        seen.append((str(request.url), json.loads(request.content)))
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(plane), **kw))
    with TestClient(create_app()) as client:
        client.headers.update({"Authorization": "Bearer test.session.jwt", "X-Tenant-ID": tenant})
        yield client, body, row, replies, seen


def test_staged_operator_ban_and_lift(staged):
    client, body, row, replies, seen = staged
    replies.append(httpx.Response(200, json=row))
    reply = client.post(PATH, json=body)
    assert reply.status_code == 201 and reply.json() == dict(row, active=True, notice=None)
    assert reply.headers["cache-control"] == "no-store"
    suffix = f"/{row['id']}/lift"
    lifted = dict(row, lifted_at="2026-01-02T00:00:00Z", lifted_by="operator", lift_reason="done")
    replies.append(httpx.Response(200, json=lifted))
    reply = client.post(PATH + suffix, json={"reason": "done"})
    assert reply.status_code == 200 and reply.json() == dict(lifted, active=False, notice=None)
    url = "https://plane.invalid/api/v1/hypermesh/internal/user/bans"
    assert seen == [(url, dict(body, tenant_id=row["tenant_id"])),
                    (url + suffix, dict(reason="done", tenant_id=row["tenant_id"]))]


def test_staged_refuses_ambiguous_writes(staged, monkeypatch):
    client, body, row, replies, seen = staged
    for bad in (dict(row, tenant_id=str(uuid4())), dict(row, subject_id=str(uuid4())),
                dict(row, lifted_by="someone"), dict(row, secret="private")):
        replies.append(httpx.Response(200, json=bad))
        assert client.post(PATH, json=body).status_code == 503
    for upstream, expected in ((403, 403), (409, 409), (307, 503), (500, 503)):
        replies.append(httpx.Response(upstream, text="private"))
        response = client.post(PATH, json=body)
        assert response.status_code == expected and "private" not in response.text
    assert len(seen) == 8
    assert client.post(PATH + "/not-a-uuid/lift", json={"reason": "done"}).status_code == 422
    assert client.post(PATH, json=dict(body, actor="other")).status_code == 422
    assert client.post(PATH, json=dict(body, email="operator@example.org")).status_code == 503
    monkeypatch.setenv("PLANE_USER_BAN_WRITE_TOKEN", "lookup-test")
    assert client.post(PATH, json=body).status_code == 503
    monkeypatch.setenv("PLANE_USER_BAN_WRITE_TOKEN", "write-test")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "http://plane.invalid")
    assert client.post(PATH, json=body).status_code == 503
    del client.headers["authorization"]
    assert client.post(PATH, json=body).status_code == 401
    assert len(seen) == 8
