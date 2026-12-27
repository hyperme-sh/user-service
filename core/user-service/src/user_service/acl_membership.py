"""Resolve a single active membership for the private ACL owner."""
import hmac
import os
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from fastapi.responses import JSONResponse

from user_service.plane_read import NO_STORE, plane_read

router = APIRouter(prefix="/internal/acl")


class MembershipLookup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    group_id: UUID
    subject: str = Field(min_length=1, max_length=512)


@router.post("/group-membership")
async def lookup_membership(body: MembershipLookup, request: Request):
    secret = os.environ.get("ACL_MEMBERSHIP_LOOKUP_TOKEN", "")
    supplied = request.headers.getlist("authorization")
    if not secret:
        raise HTTPException(503, "ACL membership lookup is unconfigured")
    if len(supplied) != 1 or not hmac.compare_digest(supplied[0].encode(), f"Bearer {secret}".encode()):
        raise HTTPException(401, "ACL membership credential required")
    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Membership tenant mismatch")
    if not body.subject.strip() or any(ord(char) < 32 or ord(char) == 127 for char in body.subject):
        raise HTTPException(422, "Verified subject required")
    result = await plane_read(body.model_dump(mode="json"), supplied[0],
                              operation="group-membership", token_env_var="PLANE_USER_MEMBERSHIP_TOKEN",
                              unavailable="Membership unavailable")
    if not isinstance(result, dict) or set(result) != {"member"} or type(result["member"]) is not bool:
        raise HTTPException(503, "Invalid membership response", headers=NO_STORE)
    return JSONResponse(result, headers=NO_STORE)
