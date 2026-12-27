"""Commit administrator-authorized group changes once through Plane."""
import os
from uuid import UUID

from fastapi import HTTPException

from user_service.plane_read import NO_STORE, plane_post


async def change_membership(operation, tenant_id, user_id, group_id, actor_id):
    unavailable = "Membership change unavailable"
    token = os.getenv("PLANE_USER_MEMBERSHIP_WRITE_TOKEN", "").strip()
    if not token or token in {
        os.getenv("PLANE_USER_MEMBERSHIP_TOKEN", "").strip(),
        os.getenv("ACL_MEMBERSHIP_LOOKUP_TOKEN", "").strip(),
    }:
        raise HTTPException(503, unavailable, headers=NO_STORE)
    query = dict(operation=operation, tenant_id=str(tenant_id), user_id=str(user_id),
                 group_id=str(group_id), actor_id=str(actor_id) if actor_id else None)
    errors = {404: "Membership not found"}
    if operation == "add":
        errors = {404: "User or group not found", 409: "User already in group"}
    result = await plane_post(
        query, None, operation="group-membership/change",
        token_env_var="PLANE_USER_MEMBERSHIP_WRITE_TOKEN", unavailable=unavailable, errors=errors,
    )
    if not isinstance(result, dict) or set(result) != {"id"} or not isinstance(result["id"], str):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    try:
        membership_id = UUID(result["id"])
    except ValueError:
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
    if not membership_id.int or str(membership_id) != result["id"]:
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return result
