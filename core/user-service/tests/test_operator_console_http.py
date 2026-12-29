"""HTTP console gate. Does not open a database."""

from __future__ import annotations

import uuid

import httpx
import pytest
from fastapi import FastAPI

from api.infrastructure.security.tenant_session_jwt import mint_tenant_session_jwt
from user_service.interfaces.api.operator_routes import router


def _app() -> FastAPI:
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    return app


def _headers(permissions: list[str], *, roles: list[str] | None = None) -> dict[str, str]:
    tenant_id = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    token = mint_tenant_session_jwt(
        claims={
            "sub": "operator-1",
            "email": "op@example.com",
            "realm_access": {"roles": roles or ["admin"]},
            "groups": ["host"],
            "scope": "openid",
            "permissions": permissions,
        },
        tenant_id=tenant_id,
    )
    return {
        "Authorization": f"Bearer {token}",
        "X-Tenant-ID": str(tenant_id),
    }


@pytest.fixture(autouse=True)
def _exchange_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.core import config as api_config

    monkeypatch.setattr(
        api_config.settings,
        "api_key_exchange_jwt_secret",
        "test-api-key-exchange-secret-min-32-chars!!",
    )


@pytest.mark.asyncio
async def test_session_requires_operator_console_claim():
    app = _app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        admin = await client.get(
            "/api/v1/operator/session",
            headers=_headers(["host:manage_tenants", "org:own"], roles=["admin"]),
        )
        assert admin.status_code == 403
        assert admin.json()["detail"] == "operator:console required"

        opened = await client.get(
            "/api/v1/operator/session",
            headers=_headers(["operator:console", "operator:support"]),
        )
        assert opened.status_code == 200, opened.text
        body = opened.json()
        assert body["operator_console"] is True
        assert body["operator_support"] is True
        assert body["operator_program"] is False
        assert "password" not in body


@pytest.mark.asyncio
async def test_ban_and_lift_do_not_return_a_mail_secret():
    app = _app()
    transport = httpx.ASGITransport(app=app)
    user_id = uuid.uuid4()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/api/v1/operator/bans",
            headers=_headers(["operator:console", "operator:support"]),
            json={
                "subject_kind": "user",
                "subject_id": str(user_id),
                "reason": "abuse",
                "email": "person@example.com",
            },
        )
        assert created.status_code == 201, created.text
        payload = created.json()
        assert payload["active"] is True
        assert payload["notice"]["sent"] is False
        assert payload["notice"]["detail"] == "message was not sent"
        blob = str(payload)
        assert "key-" not in blob
        assert "reset?" not in blob
        lifted = await client.post(
            f"/api/v1/operator/bans/{payload['id']}/lift",
            headers=_headers(["operator:console", "operator:support"]),
            json={"reason": "reviewed", "email": "person@example.com"},
        )
        assert lifted.status_code == 200, lifted.text
        assert lifted.json()["active"] is False


@pytest.mark.parametrize("path", ["audit", "directory/users", "directory/organizations"])
@pytest.mark.parametrize("permissions", [[], ["operator:console"], ["operator:support"]])
async def test_console_reads_require_both_console_and_support(path, permissions):
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/api/v1/operator/{path}", headers=_headers(permissions))
        assert response.status_code == 403, response.text


@pytest.mark.parametrize("query", ["limit=0", "limit=201", "offset=-1"])
async def test_audit_rejects_unbounded_or_negative_pagination(query):
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/api/v1/operator/audit?{query}",
                                    headers=_headers(["operator:console", "operator:support"]))
        assert response.status_code == 422, response.text


@pytest.mark.parametrize("path", ["audit", "directory/users", "directory/organizations"])
async def test_console_reads_refuse_cross_tenant_header(path):
    headers = _headers(["operator:console", "operator:support"])
    headers["X-Tenant-ID"] = str(uuid.uuid4())
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/api/v1/operator/{path}", headers=headers)
        assert response.status_code == 403, response.text


async def test_authorized_audit_reads_preserve_public_fields_and_page_metadata(monkeypatch):
    from api.domain.operator.audit import operator_audit
    from user_service.interfaces.api import operator_routes

    headers = _headers(["operator:console", "operator:support"])
    operator_audit().clear()
    try:
        row = operator_audit().append(
            tenant_id=uuid.UUID(headers["X-Tenant-ID"]), actor="operator-1", action="role",
            target_kind="user", target_id=str(uuid.uuid4()), reason="reviewed",
        )

        async def fetch(query, caller, **kwargs):
            assert kwargs["operator_session"] == headers["Authorization"].split()[1]
            assert kwargs["operation"] == "operator/audit"
            assert query == dict(tenant_id=headers["X-Tenant-ID"], limit=1, offset=0)
            return dict(query, items=[row.public()])

        monkeypatch.setattr(operator_routes.operator_history, "plane_post", fetch)
        operator_audit().clear()
        transport = httpx.ASGITransport(app=_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/api/v1/operator/audit?limit=1&offset=0", headers=headers)
            assert response.status_code == 200, response.text
            assert response.json() == {"items": [row.public()], "limit": 1, "offset": 0}
    finally:
        operator_audit().clear()


@pytest.mark.parametrize("permissions", [[], ["operator:console"], ["operator:support"]])
async def test_password_reset_requires_console_and_support(permissions):
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/v1/operator/mail/password-reset", headers=_headers(permissions),
                                     json={"user_id": str(uuid.uuid4()), "email": "person@example.com", "reason": "request"})
        assert response.status_code == 403


@pytest.mark.parametrize("action", ["role", "membership", "audit"])
@pytest.mark.parametrize("allowed", [True, False])
async def test_scoped_operator_uses_plane_authority(monkeypatch, action, allowed):
    from fastapi import HTTPException
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local authority lookup"))
    headers = _headers([], roles=["member"])
    tenant = headers["X-Tenant-ID"]
    user = str(uuid.uuid4())
    calls = []

    async def fetch(query, caller, **kwargs):
        calls.append(kwargs["operation"])
        assert query["tenant_id"] == tenant
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        if not allowed:
            raise HTTPException(403, kwargs["errors"][403])
        if action == "audit":
            return dict(query, items=[])
        if action == "role":
            return dict(tenant_id=tenant, user_id=user, role_id=query["role_id"])
        return dict(tenant_id=tenant, user_id=user, group=query["group_name"], op=query["op"])

    adapter = routes.operator_history if action == "audit" else routes.operator_directory
    monkeypatch.setattr(adapter, "plane_post", fetch)
    transport = httpx.ASGITransport(app=_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        if action == "audit":
            response = await client.get("/api/v1/operator/audit", headers=headers)
        else:
            fields = dict(role_id=str(uuid.uuid4())) if action == "role" else dict(group_name="team", op="add")
            response = await client.post(f"/api/v1/operator/users/{user}/{action}", headers=headers,
                                         json=dict(fields, reason="support request"))
    assert response.status_code == (200 if allowed else 403)
    assert calls == ["operator/" + action]


async def test_scoped_audit_rejects_session_mismatch_before_plane(monkeypatch):
    from user_service import operator_history

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(operator_history, "plane_post", lambda *a, **kw: pytest.fail("Unexpected Plane request"))
    headers = _headers(["operator:console", "operator:support"])
    headers["X-Tenant-ID"] = str(uuid.uuid4())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        assert (await client.get("/api/v1/operator/audit", headers=headers)).status_code == 403


@pytest.mark.parametrize("case", ["ok", "tenant", "kind", "subject", "repeat", "earlier", "revoked"])
async def test_ban_history_pages(monkeypatch, case):
    from fastapi import HTTPException
    from user_service import plane_operator_bans

    headers = _headers(["operator:console", "operator:support"])
    tenant = headers["X-Tenant-ID"]
    subject = str(uuid.uuid4())
    fields = dict(subject_kind="device", subject_id=subject)
    row = dict(fields, tenant_id=tenant, subject_label=None, reason="fixture", created_by="admin",
               created_at="2026-01-01T00:00:00Z", lifted_at=None, lifted_by=None, lift_reason=None)
    calls = []

    async def fetch(query, caller, **kwargs):
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert kwargs["token_env_var"] == "PLANE_USER_BAN_HISTORY_TOKEN"
        assert kwargs["operation"] == "bans/history"
        calls.append(query)
        if len(calls) == 1:
            assert query == dict(fields, tenant_id=tenant)
            rows = [dict(row, id=str(uuid.UUID(int=i)), lifted_at="2026-01-02T00:00:00Z",
                         lifted_by="admin", lift_reason="review") for i in range(1, 101)]
            return dict(tenant_id=tenant, items=rows, more=True)
        assert query == dict(calls[0], after=dict(id=str(uuid.UUID(int=100)), created_at=row["created_at"]))
        if case == "revoked":
            raise HTTPException(403, kwargs["errors"][403])
        final = dict(row, id=str(uuid.UUID(int=101)))
        final.update({"tenant": dict(tenant_id=str(uuid.uuid4())), "kind": dict(subject_kind="group"),
                      "subject": dict(subject_id=str(uuid.uuid4())),
                      "earlier": dict(created_at="2025-12-31T00:00:00Z"),
                      "repeat": dict(id=str(uuid.UUID(int=1)))}.get(case, {}))
        return dict(tenant_id=tenant, items=[final], more=False)

    monkeypatch.setattr(plane_operator_bans, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.get("/api/v1/operator/bans", params=fields, headers=headers)
    assert len(calls) == 2
    assert response.status_code == {"ok": 200, "revoked": 403}.get(case, 503)
    if case == "ok":
        assert response.headers["cache-control"] == "no-store"
        items = response.json()["items"]
        assert [item["active"] for item in items] == [False] * 100 + [True]
        assert items[0]["lifted_at"] == "2026-01-02T00:00:00+00:00"
        assert items[-1] == dict(row, id=str(uuid.UUID(int=101)), active=True,
                                 created_at="2026-01-01T00:00:00+00:00")


@pytest.mark.parametrize("case", ["ok", "foreign", "subject", "kind", "lifted", "deleted", "extra", "total", "denied"])
async def test_operator_user_search(monkeypatch, case):
    from fastapi import HTTPException
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local lookup"))
    headers = _headers([])
    tenant = headers["X-Tenant-ID"]
    user = str(uuid.uuid4())
    ban = dict(id=str(uuid.uuid4()), subject_kind="user", subject_id=user, tenant_id=tenant,
               subject_label=None, reason="fixture", created_by="admin", created_at="2026-01-01T00:00:00Z",
               lifted_at=None, lifted_by=None, lift_reason=None)
    member = dict(id=user, tenant_id=tenant, first_name="A", last_name="B", gender="unknown",
                  email="member@example.org", is_active=True, role_id=None, deleted_at=None,
                  sociacl_attributes=None, active_ban=ban)
    ban.update({"subject": dict(subject_id=str(uuid.uuid4())), "kind": dict(subject_kind="group"),
                "lifted": dict(lifted_at="2026-01-02T00:00:00Z")}.get(case, {}))
    member.update({"foreign": dict(tenant_id=str(uuid.uuid4())), "deleted": dict(deleted_at="2026-01-01T00:00:00Z"),
                   "extra": dict(keycloak_sub="unexpected")}.get(case, {}))

    async def fetch(query, caller, **kwargs):
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert kwargs["operation"] == "operator/users"
        assert kwargs["token_env_var"] == "PLANE_USER_OPERATOR_DIRECTORY_TOKEN"
        assert query == dict(tenant_id=tenant, q="member", limit=2, offset=1)
        if case == "denied":
            raise HTTPException(403, kwargs["errors"][403])
        return dict(query, total=0 if case == "total" else 2, items=[member])

    monkeypatch.setattr(routes.operator_search, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.get("/api/v1/operator/directory/users?q=member&limit=2&offset=1", headers=headers)
    assert response.status_code == {"ok": 200, "denied": 403}.get(case, 503)
    if case == "ok":
        assert response.headers["cache-control"] == "no-store"
        expected = dict(member, active_ban=dict(ban, active=True, created_at="2026-01-01T00:00:00+00:00"))
        assert response.json() == dict(items=[expected], limit=2, offset=1, total=2)


@pytest.mark.parametrize("case", ["ok", "foreign", "denied", "wrong-query", "wrong-limit"])
async def test_operator_organization_search(monkeypatch, case):
    from fastapi import HTTPException
    from user_service import organization_directory
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local authority lookup"))
    headers = _headers([])
    tenant = headers["X-Tenant-ID"]
    row = dict(id=str(uuid.uuid4()), tenant_id=tenant, legal_name="North Lab")

    async def fetch(query, caller, **kwargs):
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert kwargs["operation"] == "operator/organizations"
        assert kwargs["token_env_var"] == "PLANE_USER_OPERATOR_DIRECTORY_TOKEN"
        assert query == dict(tenant_id=tenant, q="north", limit=100, offset=0)
        if case == "denied":
            raise HTTPException(403, kwargs["errors"][403])
        page = dict(query, items=[row], total=1)
        if case == "foreign":
            page["items"] = [dict(row, tenant_id=str(uuid.uuid4()))]
        if case == "wrong-query":
            page["q"] = None
        if case == "wrong-limit":
            page["limit"] = 500
        return page

    monkeypatch.setattr(organization_directory, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.get("/api/v1/operator/directory/organizations?q=north", headers=headers)
    assert response.status_code == {"ok": 200, "denied": 403}.get(case, 503)
    if case == "ok":
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == dict(items=[row])


@pytest.mark.parametrize("path", ["session", "plugins", "plugins/unknown", "networks/catalog"])
@pytest.mark.parametrize("case", ["allowed", "denied", "tenant", "subject"])
async def test_scoped_console_metadata(monkeypatch, path, case):
    from fastapi import HTTPException
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local authority lookup"))
    headers = _headers(["operator:console"] if case == "denied" else [])
    tenant = headers["X-Tenant-ID"]
    probes = []

    def probe(url, *, fetch):
        probes.append(url)
        return True, "healthy"

    monkeypatch.setattr(routes, "ping_health", probe)
    calls = []

    async def fetch(query, caller, **kwargs):
        assert query == dict(tenant_id=tenant)
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert kwargs["token_env_var"] == "PLANE_USER_OPERATOR_DIRECTORY_TOKEN"
        calls.append(kwargs["operation"])
        if case == "denied":
            raise HTTPException(403, kwargs["errors"][403])
        return dict(tenant_id=str(uuid.uuid4()) if case == "tenant" else tenant,
                    subject="other" if case == "subject" else "operator-1")

    monkeypatch.setattr(routes.operator_directory, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.get("/api/v1/operator/" + path, headers=headers)
    assert calls == ["operator/authority"]
    assert len(probes) == (3 if path == "networks/catalog" and case == "allowed" else 0)
    expected = 404 if path == "plugins/unknown" else 200
    assert response.status_code == {"allowed": expected, "denied": 403}.get(case, 503)
    if response.status_code == 200:
        assert response.headers["cache-control"] == "no-store"
        if path == "session":
            assert response.json()["sub"] == "operator-1"
            assert response.json()["operator_console"] is True
            assert response.json()["operator_support"] is True
        elif path == "networks/catalog":
            assert [card["name"] for card in response.json()["catalog"]] == ["turn", "oracles", "payments-access"]
        else:
            assert "plugins" in response.json()


@pytest.mark.parametrize("case", ["ok", "denied", "revoked", "foreign", "mismatch"])
async def test_peer_save_and_read(monkeypatch, case):
    from fastapi import HTTPException
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local peer access"))
    headers = _headers([])
    tenant = headers["X-Tenant-ID"]
    fields = dict(display_name="Lab", base_url="https://peer.invalid", peer_tenant_id="external")
    row = dict(fields, tenant_id=tenant, checked_at="2026-01-01T00:00:00+00:00", id=str(uuid.uuid4()),
               last_health_ok=False, last_health_detail="offline")
    calls = []

    async def fetch(query, caller, **kwargs):
        operation = kwargs["operation"]
        calls.append(operation)
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert query["tenant_id"] == tenant
        if operation == "operator/authority":
            if case == "denied":
                raise HTTPException(403, kwargs["errors"][403])
            return dict(tenant_id=tenant, subject="operator-1")
        if operation == "operator/peers/save":
            assert kwargs["token_env_var"] == "PLANE_USER_PEER_WRITE_TOKEN"
            assert query == {k: v for k, v in row.items() if k not in ("id", "checked_at")}
            if case == "revoked":
                raise HTTPException(403, kwargs["errors"][403])
            return dict(row, display_name="other") if case == "mismatch" else row
        assert operation == "operator/peers/list"
        assert kwargs["token_env_var"] == "PLANE_USER_PEER_READ_TOKEN"
        item = dict(row, tenant_id=str(uuid.uuid4())) if case == "foreign" else row
        return dict(items=[item], more=False, tenant_id=tenant)

    def ping(url):
        calls.append(url)
        return False, "offline"

    monkeypatch.setattr(routes, "_default_ping", ping)
    monkeypatch.setattr(routes.operator_directory, "plane_post", fetch)
    monkeypatch.setattr(routes.operator_peers, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        saved = await client.post("/api/v1/operator/peers", headers=headers, json=fields)
        assert saved.status_code == {"denied": 403, "revoked": 403, "mismatch": 503}.get(case, 201)
        if case == "denied":
            assert calls == ["operator/authority"]
            return
        assert calls == ["operator/authority", "https://peer.invalid/health", "operator/peers/save"]
        if saved.status_code == 201:
            assert saved.json() == row
            reply = await client.get("/api/v1/operator/peers", headers=headers)
            assert reply.status_code == (503 if case == "foreign" else 200)
            if case == "ok":
                assert reply.headers["cache-control"] == "no-store"
                assert reply.json() == dict(items=[row])


async def test_unscoped_catalog_still_requires_support(monkeypatch):
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "0")
    monkeypatch.setattr(routes, "ping_health", lambda *a, **kw: pytest.fail("Unauthorized probe"))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.get("/api/v1/operator/networks/catalog", headers=_headers(["operator:console"]))
    assert response.status_code == 403


@pytest.mark.parametrize("case", ["ok", "denied", "missing", "foreign", "wrong-user", "uncleared"])
async def test_clear_preference_uses_plane_once(monkeypatch, case):
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("PLANE_USER_OPERATOR_EDIT_TOKEN", "edit-token")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local lookup"))
    headers = _headers([], roles=["member"])
    tenant, user = headers["X-Tenant-ID"], str(uuid.uuid4())
    calls = []

    def handle(request):
        import json

        calls.append(request)
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/operator/model-preference/clear"
        assert request.headers["authorization"] == "Bearer edit-token"
        assert request.headers["x-operator-session"] == headers["Authorization"].split()[1]
        assert request.headers["x-tenant-id"] == tenant
        assert json.loads(request.content) == dict(tenant_id=tenant, user_id=user, reason="support")
        return httpx.Response({"denied": 403, "missing": 404}.get(case, 200), json=dict(
            tenant_id=str(uuid.uuid4()) if case == "foreign" else tenant,
            user_id=str(uuid.uuid4()) if case == "wrong-user" else user,
            model_name="old" if case == "uncleared" else None,
        ))

    client_type = httpx.AsyncClient
    async with client_type(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client_type(transport=httpx.MockTransport(handle), **kw))
        response = await client.post(f"/api/v1/operator/users/{user}/model-preference/clear",
                                     headers=headers, json={"reason": "support"})
    assert len(calls) == 1
    assert response.status_code == {"ok": 200, "denied": 403, "missing": 404}.get(case, 503)
    if case == "ok":
        assert response.json() == dict(user_id=user, model_name=None)


@pytest.mark.parametrize("case", ["active", "lifted", "denied", "missing", "foreign", "wrong-user",
                                  "naive", "invalid", "wrong-type", "unavailable"])
async def test_operator_soft_delete(monkeypatch, case):
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_OPERATOR_EDIT_TOKEN", "edit-token")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local lookup"))
    headers = _headers([], roles=["member"])
    tenant, user = headers["X-Tenant-ID"], str(uuid.uuid4())
    stamp = "2026-01-01T12:00:00+00:00"
    calls = []

    def respond(request):
        import json

        calls.append(request)
        assert request.method == "POST"
        assert request.url == "https://plane.invalid/api/v1/hypermesh/internal/user/operator/soft-delete"
        assert request.headers["authorization"] == "Bearer edit-token"
        assert request.headers["x-operator-session"] == headers["Authorization"].split()[1]
        assert request.headers["x-tenant-id"] == tenant
        assert json.loads(request.content) == dict(tenant_id=tenant, user_id=user, reason="remove profile")
        status = {"denied": 403, "missing": 404, "unavailable": 503}.get(case, 200)
        return httpx.Response(status, json=dict(
            tenant_id=str(uuid.uuid4()) if case == "foreign" else tenant,
            user_id=str(uuid.uuid4()) if case == "wrong-user" else user,
            deleted_at={"naive": stamp[:19], "invalid": "bad"}.get(case, stamp),
            banned=1 if case == "wrong-type" else case == "active",
        ))

    client_type = httpx.AsyncClient
    async with client_type(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client_type(transport=httpx.MockTransport(respond), **kw))
        response = await client.post(f"/api/v1/operator/users/{user}/soft-delete",
                                     headers=headers, json={"reason": "remove profile"})
    assert len(calls) == 1
    assert response.status_code == {"active": 200, "lifted": 200, "denied": 403, "missing": 404}.get(case, 503)
    if response.status_code == 200:
        assert response.json() == dict(user_id=user, deleted_at=stamp, banned=case == "active")


@pytest.mark.parametrize("case", ["device", "contract", "user", "invalid", "denied", "foreign", "wrong", "count"])
async def test_suspension_audit_uses_plane(monkeypatch, case):
    from fastapi import HTTPException
    from user_service.interfaces.api import operator_routes as routes

    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setattr(routes, "_db", lambda: pytest.fail("Unexpected local lookup"))
    monkeypatch.setattr(routes, "ban_book", lambda: pytest.fail("Unexpected local ban log"))
    headers = _headers([], roles=["member"])
    tenant = headers["X-Tenant-ID"]
    kind = case if case in ("contract", "user") else "device"
    verb = "stop" if case in ("contract", "invalid") else "sell_pause"
    entry = dict(subject_kind=kind, subject_id="id-1", verb=verb)
    calls = []

    async def fetch(query, caller, **kwargs):
        calls.append(kwargs["operation"])
        assert query == dict(entry, tenant_id=tenant, reason="support")
        assert kwargs["operator_session"] == headers["Authorization"].split()[1]
        assert kwargs["token_env_var"] == "PLANE_USER_OPERATOR_EDIT_TOKEN"
        if case == "denied":
            raise HTTPException(403, kwargs["errors"][403])
        return dict(tenant_id=str(uuid.uuid4()) if case == "foreign" else tenant,
                    suspend=dict(entry, subject_id="other") if case == "wrong" else entry,
                    ban_rows=True if case == "count" else 7)

    monkeypatch.setattr(routes.operator_directory, "plane_post", fetch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app()), base_url="http://test") as client:
        response = await client.post("/api/v1/operator/suspend", headers=headers,
                                     json=dict(entry, reason=" support "))
    expected = {"device": 200, "contract": 200, "user": 422, "invalid": 422, "denied": 403}.get(case, 503)
    assert response.status_code == expected
    assert calls == ([] if expected == 422 else ["operator/suspend"])
    if expected == 200:
        assert response.json() == dict(suspend=entry, ban_rows=7)
        assert response.headers["cache-control"] == "no-store"
