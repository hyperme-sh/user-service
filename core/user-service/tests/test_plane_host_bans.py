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


REGISTRATION = PATH + "/bans"
HOST_TENANT = "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"
HOST_SUBJECT = "b5c6ec59-ffbd-5516-b65d-90fa3c14a7e1"


@pytest.fixture
def registration(monkeypatch):
    for name in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE",
                 "HOST_IDENTITY_OWNER_TOKEN_FILE"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {
        "HYPERMESH_DEPLOYMENT_TIER": "test",
        "KEYCLOAK_ISSUER": "https://auth.test.hyperme.sh/realms/controlplane",
        "USER_SCOPED_AUTHORITY_REQUIRED": "1",
        "HYPERMESH_PLANE_URL": "http://plane:8000",
        "HOST_IDENTITY_OWNER_TOKEN": "a" * 64,
        "PLANE_USER_BANS_TOKEN": "b" * 64,
    }.items():
        monkeypatch.setenv(name, value)
    query = dict(version=1, operation="bans", request_id=str(uuid4()), tenant_id=HOST_TENANT,
                 users=[str(uuid4()), HOST_SUBJECT], groups=[str(uuid4()), str(uuid4())], devices=[])
    headers = {"Authorization": "Bearer " + "a" * 64, "X-Tenant-ID": HOST_TENANT}
    seen, replies = [], []

    def plane(request):
        seen.append(request)
        assert request.method == "POST"
        assert request.url == "http://plane:8000/api/v1/hypermesh/internal/user/active-ban"
        assert request.headers["Authorization"] == "Bearer " + "b" * 64
        assert request.headers["X-Tenant-ID"] == query["tenant_id"]
        assert json.loads(request.content) == {
            k: v for k, v in query.items() if k not in ("operation", "version")
        }
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(plane), **kw))
    with TestClient(create_app()) as client:
        yield SimpleNamespace(client=client, query=query, headers=headers, replies=replies, seen=seen)


@pytest.mark.parametrize("banned", [True, False])
def test_registration_preserves_subjects_and_ban_decision(registration, banned):
    from datetime import datetime

    s = registration
    if banned:
        s.query["users"] = [HOST_SUBJECT, HOST_SUBJECT]
    result = dict(request_id=s.query["request_id"], tenant_id=HOST_TENANT, banned=banned)
    s.replies.append(httpx.Response(200, json=result))
    reply = s.client.post(REGISTRATION, headers=s.headers, json=s.query)
    assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"
    facts = reply.json()
    observed = facts.pop("observed_at")
    assert datetime.fromisoformat(observed).utcoffset() is not None
    assert facts == dict(result, version=1, operation="bans")
    assert len(s.seen) == 1


def test_registration_requires_exact_scope_and_credentials(registration, monkeypatch):
    s = registration
    for name, value in (
        ("KEYCLOAK_ISSUER", "https://auth.hyperme.sh/realms/controlplane"),
        ("HYPERMESH_DEPLOYMENT_TIER", "production"),
        ("USER_SCOPED_AUTHORITY_REQUIRED", "0"),
        ("PLANE_USER_BANS_TOKEN", "a" * 64),
        ("HOST_IDENTITY_OWNER_TOKEN", ""),
        ("HYPERMESH_PLANE_URL", "http://other:8000"),
        ("HYPERMESH_PLANE_URL", "http://plane:8000/path"),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(name, value)
            assert s.client.post(REGISTRATION, headers=s.headers, json=s.query).status_code == 503
    for name, value in s.headers.items():
        duplicate = [*s.headers.items(), (name, value)]
        assert s.client.post(REGISTRATION, headers=duplicate, json=s.query).status_code in (401, 403)
    assert s.client.post(REGISTRATION, json=s.query).status_code == 401
    for changes in (dict(tenant_id=str(uuid4())), dict(users=[str(uuid4())]), dict(groups=[]),
                    dict(devices=[str(uuid4())]), dict(operation="member"), dict(version=True)):
        assert s.client.post(REGISTRATION, headers=s.headers, json=s.query | changes).status_code in (403, 422)
    assert not s.seen


def test_registration_refuses_unbound_responses(registration):
    s = registration
    valid = dict(request_id=s.query["request_id"], tenant_id=HOST_TENANT, banned=False)
    for reply in (httpx.Response(503), httpx.Response(200, json=dict(valid, request_id=str(uuid4()))),
                  httpx.Response(200, json=dict(valid, banned=0))):
        s.replies.append(reply)
        assert s.client.post(REGISTRATION, headers=s.headers, json=s.query).status_code == 503
    assert len(s.seen) == 3


def test_standard_host_authority_remains_https_only(staged, monkeypatch):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "http://plane:8000")
    assert staged.client.post(PATH, headers=staged.headers, json=staged.query).status_code == 503
    assert not staged.seen


@pytest.mark.parametrize("banned", [True, False])
def test_startup_ban_is_only_for_the_exact_renter(registration, monkeypatch, banned):
    from user_service.plane_startup_owner import PERSON, TENANT

    s = registration
    path = PATH + "/startup-bans"
    s.query.update(tenant_id=TENANT, users=[PERSON], groups=[])
    s.headers["X-Tenant-ID"] = TENANT
    monkeypatch.setenv("STARTUP_IDENTITY_ENABLED", "0")
    assert s.client.post(path, headers=s.headers, json=s.query).status_code == 403
    monkeypatch.setenv("STARTUP_IDENTITY_ENABLED", "1")
    for changes in (dict(tenant_id=HOST_TENANT), dict(users=[HOST_SUBJECT]), dict(users=[PERSON, PERSON]),
                    dict(groups=[str(uuid4())]), dict(devices=[str(uuid4())]), dict(operation="member")):
        assert s.client.post(path, headers=s.headers, json=s.query | changes).status_code in (403, 422)
    assert s.client.post(path, json=s.query).status_code == 401
    assert s.client.post(REGISTRATION, headers=s.headers, json=s.query).status_code == 422
    assert not s.seen
    result = dict(request_id=s.query["request_id"], tenant_id=TENANT, banned=banned)
    s.replies.append(httpx.Response(200, json=result))
    reply = s.client.post(path, headers=s.headers, json=s.query)
    assert reply.status_code == 200 and reply.headers["cache-control"] == "no-store"
    assert reply.json()["banned"] is banned
    assert len(s.seen) == 1


@pytest.mark.parametrize("blocked", [True, False])
def test_lab_bans_only_one_device_and_exact_owner(registration, blocked):
    s = registration
    s.query.update(users=[HOST_SUBJECT], groups=[], devices=[str(uuid4())])
    url = PATH + "/lab-bans"
    result = dict(request_id=s.query["request_id"], tenant_id=HOST_TENANT, banned=blocked)
    s.replies.append(httpx.Response(200, json=result))
    reply = s.client.post(url, headers=s.headers, json=s.query)
    assert reply.status_code == 200 and reply.json()["banned"] is blocked
    assert reply.headers["cache-control"] == "no-store"
    for change in (dict(users=[str(uuid4())]), dict(groups=[str(uuid4())]), dict(devices=[]),
                   dict(devices=[str(uuid4()), str(uuid4())]), dict(tenant_id=str(uuid4()))):
        assert s.client.post(url, headers=s.headers, json={**s.query, **change}).status_code in (403, 422)
    assert len(s.seen) == 1


def test_staged_tenant_activity_keeps_host_boundaries(staged, monkeypatch):
    s = staged
    query = dict(s.query, operation="tenant-active", groups=[])
    assert s.client.post(PATH, json=query).status_code == 401
    member = dict(query, operation="member", subject="host")
    assert s.client.post(PATH, headers=s.headers, json=member).status_code == 503
    for token in ("", "a" * 64):
        monkeypatch.setenv("PLANE_USER_HOST_TENANT_TOKEN", token)
        assert s.client.post(PATH, headers=s.headers, json=query).status_code == 503
    monkeypatch.setenv("PLANE_USER_HOST_TENANT_TOKEN", "tenant-read")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "http://plane:8000")
    reply = s.client.post(PATH, headers=s.headers, json=query)
    assert reply.status_code == 503
    assert reply.headers["cache-control"] == "no-store"
    assert not s.seen
