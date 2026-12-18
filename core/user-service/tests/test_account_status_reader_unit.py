"""Private reader contracts with an isolated HTTP transport."""
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException
from user_service import account_status_reader as reader


async def test_default_off(monkeypatch):
    monkeypatch.delenv("ACCOUNT_STATUS_READER_ENABLED", raising=False)
    read = AsyncMock()
    monkeypatch.setattr(reader, "plane_status", read)
    app = reader.create_app()
    with pytest.raises(RuntimeError, match="disabled"):
        async with app.router.lifespan_context(app):
            pass
    read.assert_not_called()


async def test_exact_person_and_separate_api_key_authority(monkeypatch):
    read = AsyncMock(return_value=False)
    key = AsyncMock(return_value=True)
    monkeypatch.setattr(reader, "plane_status", read)
    monkeypatch.setattr(reader, "key_blocked", key)
    assert await reader.check(reader.Principal(subject="person")) == {"blocked": False}
    assert await reader.check(reader.Principal(subject="apikey:abc")) == {"blocked": True}
    assert await reader.check(reader.Principal(subject=" ")) == {"blocked": True}
    read.assert_awaited_once_with("person")
    key.assert_awaited_once()


@pytest.mark.parametrize("payload", [{"blocked": 0}, {"blocked": None}, {}, {"ready": False}])
async def test_invalid_or_filtered_response_refused(monkeypatch, payload):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_USER_STATUS_TOKEN", "fixture")
    real = httpx.AsyncClient

    def respond(request):
        assert request.headers["Authorization"] == "Bearer fixture"
        assert request.url.host == "plane.example"
        return httpx.Response(200, json=payload)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(respond), **kw))
    with pytest.raises(RuntimeError, match="unavailable"):
        await reader.plane_status("person")
    with pytest.raises(RuntimeError, match="unavailable"):
        await reader.plane_status()


def test_private_routes_keep_owner_auth_and_exclude_mutations():
    app = reader.create_app()
    routes = {r.path: r for r in app.routes}
    assert len(routes) == 2
    status = next(route for path, route in routes.items() if path.endswith('/check'))
    assert status.endpoint is reader.check
    assert all(any(d.call is reader.require_reader for d in route.dependant.dependencies)
               for route in routes.values())
    def denied():
        raise HTTPException(403, 'refused')
    app.dependency_overrides[reader.require_reader] = denied
    client = TestClient(app)
    for method, path in [('post', status.path), ('get', '/internal/ready')]:
        response = getattr(client, method)(path, **({'json': {'subject': 'fixture'}} if method == 'post' else {}))
        assert response.status_code == 403


def test_native_reader_auth_rejects_wrong_caller(monkeypatch):
    from fastapi import Response
    from starlette.requests import Request
    from user_service import closure_contracts
    monkeypatch.setattr(closure_contracts, 'authorized_call', lambda headers: False)
    with pytest.raises(HTTPException) as refused:
        reader.require_reader(Request({'type': 'http', 'headers': []}), Response())
    assert refused.value.status_code == 403


async def test_oversized_status_stops_reading(monkeypatch):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_USER_STATUS_TOKEN", "fixture")
    real = httpx.AsyncClient

    class Oversized(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b" " * 2048
            pytest.fail("reader continued past its response limit")

    transport = httpx.MockTransport(lambda request: httpx.Response(200, stream=Oversized()))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=transport, **kw))
    with pytest.raises(RuntimeError, match="unavailable"):
        await reader.plane_status("person")
