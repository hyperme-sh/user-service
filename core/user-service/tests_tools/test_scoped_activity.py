from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from user_service import plane_host_tenant
from user_service.plane_host_tenant import scoped_activity


@pytest.mark.asyncio
async def test_activity_requires_current_scoped_plane_decision(monkeypatch):
    tenant = uuid4()
    seen = set()
    replies = iter([{"active": True}, {"active": False}, {"active": None}, {"active": 1},
                    {"active": True, "scoped": False}, {"active": True, "tenant_id": str(uuid4())},
                    {"active": True, "request_id": str(uuid4())}])

    async def post(query, caller, *, operation, token_env_var, unavailable):
        assert operation == "host-tenant" and token_env_var == "PLANE_USER_HOST_TENANT_TOKEN"
        assert caller is None and query["scoped"] is True and query["tenant_id"] == str(tenant)
        request_id = UUID(query["request_id"])
        assert request_id not in seen
        seen.add(request_id)
        return query | next(replies)

    monkeypatch.setattr(plane_host_tenant, "plane_post", post)
    assert await scoped_activity(tenant) is True
    assert await scoped_activity(tenant) is False
    for _ in range(5):
        with pytest.raises(HTTPException) as error:
            await scoped_activity(tenant)
        assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_login_denies_inactive_tenant_before_opening_session(monkeypatch):
    from user_service.scope_adapter import establish_login_tenant

    tenant = uuid4()
    monkeypatch.setenv("USER_LOGIN_TENANT_ID", str(tenant))
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("KEYCLOAK_ISSUER", "issuer")
    monkeypatch.setenv("USER_LOGIN_CLIENT_ID", "portal")

    async def inactive(destination):
        assert destination == tenant
        return False

    monkeypatch.setattr(plane_host_tenant, "scoped_activity", inactive)
    with pytest.raises(HTTPException) as error:
        await establish_login_tenant(None, {"sub": "person", "iss": "issuer", "azp": "portal"})
    assert error.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("setting,value", [
    ("USER_LOGIN_TENANT_ID", None),
    ("USER_LOGIN_TENANT_ID", "invalid-tenant-marker"),
    ("USER_SCOPED_AUTHORITY_REQUIRED", None),
    ("USER_SCOPED_AUTHORITY_REQUIRED", "invalid-mode-marker"),
    ("KEYCLOAK_ISSUER", None),
    ("KEYCLOAK_ISSUER", "  "),
    ("USER_LOGIN_CLIENT_ID", None),
])
async def test_login_configuration_error_names_only_setting(monkeypatch, caplog, setting, value):
    from user_service.scope_adapter import establish_login_tenant

    monkeypatch.setenv("USER_LOGIN_TENANT_ID", str(uuid4()))
    monkeypatch.setenv("USER_SCOPED_AUTHORITY_REQUIRED", "1")
    monkeypatch.setenv("KEYCLOAK_ISSUER", "issuer-marker")
    monkeypatch.setenv("USER_LOGIN_CLIENT_ID", "client-marker")
    if value is None:
        monkeypatch.delenv(setting)
    else:
        monkeypatch.setenv(setting, value)
    with pytest.raises(HTTPException) as error:
        await establish_login_tenant(None, {"sub": "subject-marker"})
    assert error.value.status_code == 503
    assert error.value.detail == "Login tenant unavailable"
    assert ("user_service.scope_adapter", 40, f"Missing or invalid login setting {setting}") in caplog.record_tuples
    assert "marker" not in caplog.text
