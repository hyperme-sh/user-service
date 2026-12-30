"""Host tenant activity shared by the staged and full User workers."""
from datetime import UTC, datetime

from fastapi import HTTPException, Request

from user_service.host_facts import Facts, Query
from user_service.plane_read import NO_STORE, plane_post
from user_service.scope_api import scoped_authority_enabled


async def tenant_activity(body: Query, request: Request) -> Facts:
    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    query = dict(tenant_id=str(body.tenant_id), request_id=str(body.request_id), scoped=scoped_authority_enabled())
    unavailable = "Host tenant status unavailable"
    data = await plane_post(query, request.headers["authorization"], operation="host-tenant",
                            token_env_var="PLANE_USER_HOST_TENANT_TOKEN", unavailable=unavailable)
    if (not isinstance(data, dict) or set(data) != {*query, "active"}
            or data["scoped"] is not query["scoped"]
            or data["tenant_id"] != query["tenant_id"] or data["request_id"] != query["request_id"]
            or (type(data["active"]) is not bool and (query["scoped"] or data["active"] is not None))):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation=body.operation,
                 observed_at=datetime.now(UTC), active=data["active"])
