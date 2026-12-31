"""Check scoped group reads against the Plane subject binding."""
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from user_service import authority_routes, group_directory, scoped_authority, tenant_directory
from user_service.interfaces.api.routes import list_user_groups


@pytest.mark.asyncio
@pytest.mark.parametrize("binding,admin,status", [
    ("self", False, 200), ("other", False, 403), ("absent", False, 403),
    ("other", True, 200), ("absent", True, 200), ("mismatch", True, 503),
    ("blocked", True, 403),
])
async def test_group_assignment_scope(monkeypatch, binding, admin, status):
    tenant, target = uuid4(), uuid4()
    session = object()
    me = SimpleNamespace(sub="issuer-subject")
    query = dict(tenant_id=str(tenant), subject=me.sub)
    row = dict(id=str(target if binding == "self" else uuid4()), tenant_id=str(tenant),
               first_name="A", last_name="B", email="a@example.org", gender="unknown",
               is_active=True, deleted_at=None, role_id=None, sociacl_attributes=None)
    reply = dict(query, user=None if binding == "absent" else row)
    if binding == "mismatch":
        reply["subject"] = "different"
    lookup = AsyncMock(return_value=reply)
    administrator = AsyncMock(return_value=admin)
    groups = AsyncMock(return_value=[])
    monkeypatch.setattr(authority_routes, "enabled", lambda: True)
    monkeypatch.setattr(scoped_authority, "actor_active", AsyncMock(return_value=binding != "blocked"))
    monkeypatch.setattr(scoped_authority, "tenant_admin", administrator)
    monkeypatch.setattr(tenant_directory, "plane_post", lookup)
    monkeypatch.setattr(group_directory, "user_groups", groups)

    if status == 200:
        assert await list_user_groups(target, tenant, me, session) == []
        groups.assert_awaited_once_with(tenant, target)
    else:
        with pytest.raises(HTTPException) as error:
            await list_user_groups(target, tenant, me, session)
        assert error.value.status_code == status
        groups.assert_not_awaited()

    if binding == "blocked":
        lookup.assert_not_awaited()
    else:
        lookup.assert_awaited_once()
        assert lookup.await_args.args == (query, None)
        assert lookup.await_args.kwargs["operation"] == "tenant-profile"
    if binding in ("absent", "other"):
        administrator.assert_awaited_once_with(session, tenant, me.sub)
    else:
        administrator.assert_not_awaited()
