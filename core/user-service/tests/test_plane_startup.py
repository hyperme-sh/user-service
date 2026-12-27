import pytest
from fastapi.testclient import TestClient

from user_service.plane_startup import create_app


def test_staged_liveness_does_not_claim_readiness(monkeypatch):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(name, raising=False)
    with TestClient(create_app()) as client:
        assert client.get("/api/v1/health/").json()["ready"] is False
        assert client.get("/ready").status_code == 503
        assert client.get("/api/v1/health/ready").status_code == 503
        response = client.post("/api/v1/user", json={"subject": "private"})
        assert response.status_code == 503
        assert response.headers["cache-control"] == "no-store"
        assert "private" not in response.text
    monkeypatch.setenv("DATABASE_URL", "private")
    with pytest.raises(ValueError, match="cannot use a database"):
        create_app()


def test_staged_host_requires_current_operator_binding(monkeypatch):
    import hashlib
    import json
    from uuid import uuid4

    import httpx
    from user_service.plane_host_setup import TENANT, TEST_ISSUER

    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE", "HYPERMESH_PLANE_URL"):
        monkeypatch.delenv(name, raising=False)
    auth = hashlib.sha256(b"auth-fixture").hexdigest()
    plane = hashlib.sha256(b"plane-fixture").hexdigest()
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", auth)
    monkeypatch.setenv("PLANE_USER_HOST_SETUP_TOKEN", plane)
    monkeypatch.setenv("KEYCLOAK_ISSUER", TEST_ISSUER)
    monkeypatch.setenv("PLANE_SERVICE_URL", "https://plane.invalid")
    subject = str(uuid4())
    grant = dict(user_id=str(uuid4()), organization_id=str(uuid4()))
    calls = set()
    replies = [dict(membership=grant), dict(membership=grant), dict(membership=None), dict(membership=None),
               dict(membership=grant, tenant_id=str(uuid4())), dict(membership=grant, request_id=str(uuid4()))]

    def answer(request):
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/host-setup"
        assert request.headers["authorization"] == "Bearer " + plane
        assert request.headers["x-tenant-id"] == TENANT
        query = json.loads(request.content)
        observed = query.pop("subject")
        assert observed == subject
        assert query["tenant_id"] == TENANT and query["request_id"] not in calls
        calls.add(query["request_id"])
        return httpx.Response(200, json=query | replies.pop(0)) if replies else httpx.Response(503)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(answer), **kw))
    root = "/api/v1/internal/identity/"
    setup = dict(subject=subject, tenant_id=TENANT)
    enroll = dict(user=dict(sub=subject, email="ignored@example.org"), requested=["host"], tenant_id=TENANT)
    with TestClient(create_app()) as client:
        assert client.post(root + "host-setup", json=setup).status_code == 401
        client.headers["Authorization"] = "Bearer " + auth
        assert client.post(root + "enroll", json=enroll | {"requested": ["host", "renter"]}).status_code == 409
        assert client.post(root + "host-setup", json=setup | {"tenant_id": str(uuid4())}).status_code == 403
        assert not calls
        response = client.post(root + "enroll", json=enroll)
        assert response.json()["host"] == dict(organization_id=grant["organization_id"], group="host", device_enrolled=False)
        assert response.headers["cache-control"] == "no-store"
        assert client.post(root + "host-setup", json=setup).json() == {"user_id": grant["user_id"]}
        assert client.post(root + "enroll", json=enroll).status_code == 409
        assert client.post(root + "host-setup", json=setup).json() is None
        for _ in range(3):
            assert client.post(root + "host-setup", json=setup).status_code == 503
        assert len(calls) == 7


def test_host_probe_rejects_constant_and_changed_membership(monkeypatch):
    from uuid import uuid4
    from user_service import host_setup_probe as probe

    monkeypatch.setenv("PLANE_STARTUP_MODE", "staged")
    monkeypatch.setenv("KEYCLOAK_ISSUER", probe.TEST_ISSUER)
    member = dict(user_id=str(uuid4()))
    host = dict(organization_id=probe.PRIMARY, group="host", device_enrolled=False)
    summary = dict(granted=["host"], refused=[], host=host, device_enrolled=False)
    answers = iter([member, None, summary, member])
    probe.check(lambda *_: next(answers))
    with pytest.raises(ValueError):
        probe.check(lambda *_: member)
    answers = iter([member, None, summary, None])
    with pytest.raises(ValueError):
        probe.check(lambda *_: next(answers))
