"""Staged TEST User confirms operator-managed Host grants without creating them."""
import asyncio
import hmac
import json
import os
import re
from uuid import UUID, uuid4

from controlplane_identity.startup import TEST_ISSUER
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict

from user_service.plane_host_bans import NO_STORE, unique_fields

router = APIRouter(prefix="/identity")
TENANT = "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    subject: str


class Identity(BaseModel):
    sub: str
    tenant_id: str | None = None


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    requested: list[str]
    user: Identity


def unavailable():
    return HTTPException(503, "Host authority unavailable", headers=NO_STORE)


def authorize(request, tenant, subject):
    auth = os.getenv("AUTH_IDENTITY_OWNER_TOKEN", "")
    plane = os.getenv("PLANE_USER_HOST_SETUP_TOKEN", "")
    if (os.getenv("KEYCLOAK_ISSUER") != TEST_ISSUER or auth == plane
            or not all(re.fullmatch("[0-9a-f]{64}", key) for key in (auth, plane))):
        raise unavailable()
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not hmac.compare_digest(headers[0].encode(), ("Bearer " + auth).encode()):
        raise HTTPException(401, "Auth credential required", headers=NO_STORE)
    scopes = request.headers.getlist("x-tenant-id")
    try:
        valid = str(UUID(subject)) == subject and UUID(subject).int
    except ValueError:
        valid = False
    if not valid or tenant != TENANT or (scopes and scopes != [TENANT]):
        raise HTTPException(403, "Invalid Host scope", headers=NO_STORE)
    return plane


async def lookup(subject, token):
    query = dict(subject=subject, tenant_id=TENANT, request_id=str(uuid4()))
    try:
        origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL", "")
        url = httpx.URL(origin)
        if origin != "http://plane:8000" and (
                url.scheme != "https" or not url.host or url.userinfo or url.path != "/" or url.query or url.fragment):
            raise ValueError()
        headers = {"Authorization": "Bearer " + token, "X-Tenant-ID": TENANT, "Accept-Encoding": "identity"}
        async with asyncio.timeout(3), httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=3) as client:
            async with client.stream("POST", url.join("/api/v1/hypermesh/internal/user/host-setup"),
                                     json=query, headers=headers) as reply:
                if reply.status_code != 200 or reply.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                raw = bytearray()
                async for chunk in reply.aiter_bytes(chunk_size=1024):
                    raw.extend(chunk)
                    if len(raw) > 1024:
                        raise ValueError()
        data = json.loads(raw, object_pairs_hook=unique_fields)
        if (not isinstance(data, dict) or set(data) != {"tenant_id", "request_id", "membership"}
                or data["tenant_id"] != TENANT or data["request_id"] != query["request_id"]):
            raise ValueError()
        grant = data["membership"]
        if grant is not None and (
                not isinstance(grant, dict) or set(grant) != {"user_id", "organization_id"}
                or not all(isinstance(v, str) and UUID(v).int and str(UUID(v)) == v for v in grant.values())):
            raise ValueError()
        return grant
    except (ValueError, TimeoutError, httpx.InvalidURL, httpx.HTTPError, RecursionError):
        raise unavailable() from None


@router.post("/host-setup")
async def setup(body: Setup, request: Request):
    token = authorize(request, body.tenant_id, body.subject)
    grant = await lookup(body.subject, token)
    return JSONResponse(None if grant is None else {"user_id": grant["user_id"]}, headers=NO_STORE)


@router.post("/enroll")
async def confirm(body: Enrollment, request: Request):
    token = authorize(request, body.tenant_id, body.user.sub)
    if body.requested != ["host"] or body.user.tenant_id not in (None, TENANT):
        raise HTTPException(409, "Only existing marketplace Host membership can be confirmed", headers=NO_STORE)
    grant = await lookup(body.user.sub, token)
    if grant is None:
        raise HTTPException(409, "Operator-managed Host membership required", headers=NO_STORE)
    host = dict(organization_id=grant["organization_id"], group="host", device_enrolled=False)
    return JSONResponse(dict(granted=["host"], refused=[], host=host, device_enrolled=False), headers=NO_STORE)
