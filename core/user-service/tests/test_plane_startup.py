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


def test_current_tenant_switch_uses_only_verified_subject(monkeypatch):
    import hashlib
    import json
    from uuid import uuid4
    import httpx
    from user_service.plane_host_setup import TENANT, TEST_ISSUER

    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE", "HYPERMESH_PLANE_URL"):
        monkeypatch.delenv(name, raising=False)
    auth = hashlib.sha256(b"auth-test").hexdigest()
    plane = hashlib.sha256(b"tenant-test").hexdigest()
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", auth)
    monkeypatch.setenv("KEYCLOAK_ISSUER", TEST_ISSUER)
    monkeypatch.setenv("PLANE_SERVICE_URL", "http://plane:8000")
    subject = str(uuid4())
    grant = dict(user_id=str(uuid4()), role_name="user", permissions=[], groups=[])
    calls = set()
    replies = [dict(grant=grant), dict(grant=None), dict(grant=grant, tenant_id=str(uuid4())),
               dict(grant=grant, request_id=str(uuid4())), dict(grant=dict(grant, permissions="admin")),
               dict(grant=dict(grant, user_id="bad")), dict(grant=grant, extra=True)]

    def answer(request):
        assert request.method == "POST"
        assert str(request.url) == "http://plane:8000/api/v1/hypermesh/internal/user/tenant-switch-current"
        assert request.headers["authorization"] == "Bearer " + plane
        assert request.headers["x-tenant-id"] == TENANT
        data = json.loads(request.content)
        nonce = data.pop("request_id")
        assert nonce not in calls
        calls.add(nonce)
        assert data == dict(tenant_id=TENANT, subject=subject)
        if not replies:
            return httpx.Response(503)
        return httpx.Response(200, json={**dict(tenant_id=TENANT, request_id=nonce), **replies.pop(0)})

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(answer), **kw))
    path = "/api/v1/internal/identity/tenant-switch-current"
    body = dict(tenant_id=TENANT, user=dict(sub=subject, roles=["admin"], groups=["host"], tenant_id=None))
    with TestClient(create_app()) as client:
        monkeypatch.setenv("PLANE_USER_TENANT_SWITCH_TOKEN", auth)
        assert client.post(path, json=body).status_code == 503
        monkeypatch.setenv("PLANE_USER_TENANT_SWITCH_TOKEN", plane)
        assert client.post(path, json=body).status_code == 401
        client.headers["Authorization"] = "Bearer " + auth
        assert client.post(path, json=body, headers={"X-Tenant-ID": str(uuid4())}).status_code == 403
        assert client.post(path, json=body | {"tenant_id": str(uuid4())}).status_code == 403
        assert client.post(path, json=body | {"user": dict(sub=subject, tenant_id=str(uuid4()))}).status_code == 403
        assert not calls
        reply = client.post(path, json=body)
        assert reply.json() == grant and reply.headers["cache-control"] == "no-store"
        assert client.post(path, json=body).json() is None
        for _ in range(6):
            assert client.post(path, json=body).status_code == 503
        assert len(calls) == 8


def test_closure_routes_retain_owner_authorization(monkeypatch):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ACCOUNT_CLOSURE_ACTIONS_ENABLED", "false")
    monkeypatch.setenv("ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED", "false")
    with TestClient(create_app()) as client:
        for name in ("permit", "scope", "grant-scope", "financial-scope", "check"):
            response = client.post("/api/v1/internal/account-lifecycle/" + name, json={})
            assert response.status_code == 403
        denied = client.post("/api/v1/me/account-closure", json={"confirmation": "CLOSE MY ACCOUNT"})
        assert denied.status_code == 503 and "not enabled" in denied.json()["detail"]


@pytest.mark.parametrize("operation", ["host-setup", "host-scope"])
def test_full_test_host_reads_use_plane_without_a_database(monkeypatch, operation):
    import json
    from uuid import uuid4

    import httpx
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from user_service.app import create_app as full_app
    from user_service.plane_host_setup import TENANT, TEST_ISSUER
    from user_service.registration_ban_fixture import SUBJECT

    auth, plane = "a" * 64, "b" * 64
    monkeypatch.setenv("KEYCLOAK_ISSUER", TEST_ISSUER)
    monkeypatch.setenv("AUTH_IDENTITY_OWNER_TOKEN", auth)
    monkeypatch.setenv("PLANE_USER_HOST_SETUP_TOKEN", plane)
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    app = full_app()
    # Middleware creates a session, but any database access must fail.
    app.state.session_maker = async_sessionmaker()
    client = TestClient(app)
    query = dict(tenant_id=TENANT, subject=str(uuid4()))
    path = "/api/v1/internal/identity/" + operation
    grant = dict(user_id=str(uuid4()), organization_id=str(uuid4()))
    replies = [grant, None, dict(grant, organization_id="bad")]
    calls = []

    def answer(request):
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/host-setup"
        assert request.headers["Authorization"] == "Bearer " + plane
        assert request.headers["X-Tenant-ID"] == TENANT
        body = json.loads(request.content)
        request_id = body.pop("request_id")
        assert body == query and request_id not in calls
        calls.append(request_id)
        if not replies:
            return httpx.Response(503)
        return httpx.Response(200, json=dict(request_id=request_id, tenant_id=TENANT, membership=replies.pop(0)))

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(answer), **kw))
    assert client.post(path, json=query).status_code == 401
    client.headers["Authorization"] = "Bearer " + auth
    assert client.post(path, json=dict(query, subject=SUBJECT)).json() is None
    assert client.post(path, json=dict(query, tenant_id=str(uuid4()))).status_code == 403
    assert not calls
    result = client.post(path, json=query)
    assert result.headers["cache-control"] == "no-store"
    assert result.json() == (grant if operation == "host-scope" else {"user_id": grant["user_id"]})
    assert client.post(path, json=query).json() is None
    assert client.post(path, json=query).status_code == 503
    assert client.post(path, json=query).status_code == 503
    monkeypatch.delenv("HYPERMESH_PLANE_URL")
    monkeypatch.delenv("PLANE_SERVICE_URL", raising=False)
    assert "HYPERMESH_PLANE_URL" in client.post(path, json=query).json()["detail"]
    monkeypatch.delenv("PLANE_USER_HOST_SETUP_TOKEN")
    assert "PLANE_USER_HOST_SETUP_TOKEN" in client.post(path, json=query).json()["detail"]
    assert client.post(path, json=query).status_code == 503
    assert len(calls) == 4
