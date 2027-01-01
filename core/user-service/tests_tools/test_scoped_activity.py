from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from user_service import plane_host_tenant
from user_service.scoped_authority import active_tenant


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
    assert await active_tenant(None, tenant) is True
    assert await active_tenant(None, tenant) is False
    for _ in range(5):
        with pytest.raises(HTTPException) as error:
            await active_tenant(None, tenant)
        assert error.value.status_code == 503
