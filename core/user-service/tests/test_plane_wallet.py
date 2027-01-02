import json
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from user_service import plane_wallet as wallet
from user_service._startup_contract import TEST_ISSUER
from user_service.identity_enrollment import _bound_wallet

ROOT = "/api/v1/internal/identity/"
ADDRESS = "0x" + "1" * 40
BINDING = dict(keycloak_sub="alice", email=None, wallet_address=ADDRESS, bound_at="2026-11-19 00:00:00+00:00")


@pytest.fixture
def plane(monkeypatch):
    for key in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE"):
        monkeypatch.delenv(key, raising=False)
    for key, value in {"AUTH_IDENTITY_OWNER_TOKEN": "auth", wallet.READ: "read", wallet.WRITE: "write",
                       "KEYCLOAK_ISSUER": TEST_ISSUER, "HYPERMESH_PLANE_URL": "https://plane.invalid"}.items():
        monkeypatch.setenv(key, value)
    replies = []

    def answer(request):
        operation, query, reply = replies.pop(0)
        token = "write" if operation.endswith("/bind") else "read"
        assert str(request.url) == "https://plane.invalid/api/v1/hypermesh/internal/user/" + operation
        assert request.headers["authorization"] == "Bearer " + token
        assert "x-tenant-id" not in request.headers
        assert json.loads(request.content) == query
        return httpx.Response(reply) if isinstance(reply, int) else httpx.Response(200, json=reply)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(answer), **kw))
    yield replies
    assert replies == []


@pytest.mark.parametrize("full", [False, True, "other-issuer"])
def test_identity_wallet(plane, full, monkeypatch):
    if full == "other-issuer":
        monkeypatch.setenv("KEYCLOAK_ISSUER", "https://issuer.invalid")
    if full:
        from user_service.app import create_app
    else:
        from user_service.plane_startup import create_app
    app = create_app()
    app.state.session_maker = async_sessionmaker()
    client = TestClient(app)
    query = dict(subject="alice")
    get = ROOT + "get-wallet"
    bind = ROOT + "bind-wallet"
    assert client.post(get, json=query).status_code == 401
    client.headers["Authorization"] = "Bearer auth"
    assert client.get(ROOT + "wallet-command-contract").json() == {"wallet_command_version": 1}
    for value, expected in [(None, 200), (BINDING, 200), (dict(BINDING, keycloak_sub="bob"), 503)]:
        plane.append(("wallet-binding", query, dict(query, binding=value)))
        reply = client.post(get, json=query)
        assert reply.status_code == expected
        assert reply.headers["cache-control"] == "no-store"
        if expected == 200:
            assert reply.json() == value
    for command in (str(uuid4()), None):
        payload = dict(query, command_id=command, wallet_address=ADDRESS, email=None)
        result = dict(command_id=command, status="applied", binding=BINDING)
        rejected = dict(command_id=command, status="rejected", detail="Wallet binding was rejected")
        for value, status in [(dict(query, **result), 200), (dict(query, **rejected), 200 if command else 409),
                              (dict(query, **result) | {"command_id": str(uuid4())}, 503),
                              (dict(query, **result) | {"binding": dict(BINDING, wallet_address="0x"+"2"*40)}, 503),
                              (409, 409), (503, 503)]:
            plane.append(("wallet-binding/bind", payload, value))
            reply = client.post(bind, json=payload)
            assert reply.status_code == status
            if status == 200:
                assert reply.json() == (rejected if value["status"] == "rejected" else result if command else BINDING)
    monkeypatch.setenv(wallet.WRITE, "read")
    response = client.post(bind, json=payload)
    assert response.status_code == 503
    assert wallet.WRITE in response.text and wallet.READ in response.text
    monkeypatch.setenv(wallet.WRITE, "write")
    for name in (wallet.READ, wallet.WRITE, "AUTH_IDENTITY_OWNER_TOKEN", "HYPERMESH_PLANE_URL"):
        with monkeypatch.context() as env:
            env.delenv(name)
            env.delenv("PLANE_SERVICE_URL", raising=False)
            response = client.post(get, json=query)
            assert response.status_code == 503 and name in response.json()["detail"]


async def test_enrollment_wallet(plane):
    query = dict(subject="alice")
    plane.append(("wallet-binding", query, dict(query, binding=BINDING)))
    assert await _bound_wallet("alice") == ADDRESS
