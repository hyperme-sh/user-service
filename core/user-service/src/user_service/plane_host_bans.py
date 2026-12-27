"""Host-authority ban predicate for the database-free User process."""
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from user_service.host_facts import Facts, Query, authenticate
from user_service.plane_read import NO_STORE, plane_read
from user_service.scope_api import legacy_scope_guard

router = APIRouter(dependencies=[Depends(legacy_scope_guard), Depends(authenticate)])


async def predicate(query, caller):
    result = await plane_read(query, caller, operation="active-ban", token_env_var="PLANE_USER_BANS_TOKEN",
                              unavailable="Host ban status unavailable")
    if (not isinstance(result, dict) or set(result) != {"tenant_id", "request_id", "banned"}
            or result["tenant_id"] != query["tenant_id"] or result["request_id"] != query["request_id"]
            or type(result["banned"]) is not bool):
        raise HTTPException(503, "Host ban status unavailable", headers=NO_STORE)
    return result["banned"]


@router.post("/internal/host-authority", response_model=Facts)
async def lookup(body: Query, request: Request, response: Response):
    if body.operation != "bans":
        raise HTTPException(503, "User Plane operations unavailable", headers=NO_STORE)
    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    query = body.model_dump(mode="json", include={"tenant_id", "request_id", "users", "groups", "devices"})
    banned = await predicate(query, request.headers["authorization"])
    response.headers.update(NO_STORE)
    return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation="bans",
                 observed_at=datetime.now(UTC), banned=banned)
