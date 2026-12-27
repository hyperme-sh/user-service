"""Read-only identity for the TEST consumer and scoped organization checks."""
from datetime import UTC, datetime
import os
from typing import Literal
from uuid import UUID

from controlplane_identity.security.tenant_session_jwt import is_smoke_session, try_decode_tenant_session_jwt_async
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from user_service.plane_host_bans import NO_STORE
from user_service.plane_startup_owner import (
    ORGANIZATION, PERSON, PLANE, TENANT, Scope, configuration, membership,
    require_enabled, token, unavailable,
)

router = APIRouter(prefix="/authority")


class Identity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    request_id: UUID
    tenant_id: UUID


class Check(Identity):
    action: Literal["organization.read", "organization.admin"]
    organization_id: UUID


def refused():
    return HTTPException(403, "Current TEST organization session required", headers=NO_STORE)


async def current(request, body, organization):
    require_enabled()
    if os.getenv("USER_SCOPED_AUTHORITY_REQUIRED") != "1":
        raise unavailable()
    if str(body.tenant_id) != TENANT or request.headers.getlist("x-tenant-id") != [TENANT]:
        raise refused()
    auth = request.headers.getlist("authorization")
    if len(auth) != 1 or not auth[0].startswith("Bearer ") or len(auth[0]) > 16384:
        raise refused()
    claims = await try_decode_tenant_session_jwt_async(auth[0][7:])
    required = dict(tenant_id=TENANT, sub=PERSON, azp="controlplane-frontend", purpose="organization",
                    scope_kind="organization", scope_generation="startup-v1", network_id="hyperme.sh",
                    organization_id=str(organization))
    if (not claims or is_smoke_session(claims) or type(claims.get("scope_version")) is not int
            or claims["scope_version"] != 1 or any(claims.get(k) != v for k, v in required.items())
            or claims.get("https://spanopticon.dev/tenant_id", TENANT) != TENANT):
        raise refused()
    digest = claims.get("scope_manifest_sha256")
    config = configuration(digest, mismatch=403)
    command = Scope(mapping_sha256=digest, tenant_id=body.tenant_id, organization_id=organization, subject=PERSON)
    try:
        credential = token(PLANE)
    except (ValueError, OSError):
        raise unavailable() from None
    if not credential:
        raise unavailable()
    grant = await membership(config, command, credential)
    if not grant:
        raise refused()
    return grant


@router.post("/identity-context")
async def identity(body: Identity, request: Request):
    grant = await current(request, body, ORGANIZATION)
    result = body.model_dump(mode="json")
    result.update(subject=grant["subject"], user_id=grant["user_id"], observed_at=datetime.now(UTC).isoformat())
    return JSONResponse(result, headers=NO_STORE)


@router.post("/check")
async def check(body: Check, request: Request):
    grant = await current(request, body, body.organization_id)
    result = body.model_dump(mode="json")
    result.update(subject=grant["subject"], allowed=body.action == "organization.read" or grant["role"] == "admin")
    return JSONResponse(result, headers=NO_STORE)
