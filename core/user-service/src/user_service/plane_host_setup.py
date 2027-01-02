"""TEST identity reads for Host setup and current tenant selection."""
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

from user_service.plane_read import NO_STORE, unique_fields

router = APIRouter(prefix="/identity")
host_reads = APIRouter(prefix="/identity")
TENANT = "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"


class Setup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    subject: str


class Identity(BaseModel):
    sub: str
    tenant_id: str | None = None


class Switch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    user: Identity


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    requested: list[str]
    user: Identity


def unavailable():
    return HTTPException(503, "Identity authority unavailable", headers=NO_STORE)


def authorize(request, tenant, subject, *, switch=False):
    if os.getenv("KEYCLOAK_ISSUER") != TEST_ISSUER:
        raise HTTPException(503, "Invalid KEYCLOAK_ISSUER", headers=NO_STORE)
    owner = "AUTH_IDENTITY_OWNER_TOKEN"
    host = "PLANE_USER_HOST_SETUP_TOKEN"
    current = "PLANE_USER_TENANT_SWITCH_TOKEN"
    selected = current if switch else host
    tokens = {}
    for name in (owner, selected, host if switch else current):
        value = os.getenv(name, "")
        if not value and name not in (owner, selected):
            continue
        if not re.fullmatch("[0-9a-f]{64}", value):
            raise HTTPException(503, f"Missing or invalid {name}", headers=NO_STORE)
        if value in tokens:
            raise HTTPException(503, f"{name} and {tokens[value]} must differ", headers=NO_STORE)
        tokens[value] = name
    auth, plane = os.environ[owner], os.environ[selected]
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not hmac.compare_digest(headers[0].encode(), ("Bearer " + auth).encode()):
        raise HTTPException(401, "Auth credential required", headers=NO_STORE)
    scopes = request.headers.getlist("x-tenant-id")
    try:
        valid = str(UUID(subject)) == subject and UUID(subject).int
    except ValueError:
        valid = False
    if not valid or tenant != TENANT or (scopes and scopes != [TENANT]):
        raise HTTPException(403, "Invalid identity scope", headers=NO_STORE)
    return plane


def checked_grant(grant):
    if grant is None:
        return None
    if not isinstance(grant, dict) or set(grant) != {"user_id", "role_name", "permissions", "groups"}:
        raise ValueError()
    member = grant["user_id"]
    if not isinstance(member, str) or not UUID(member).int or str(UUID(member)) != member:
        raise ValueError()
    for values in ([grant["role_name"]], grant["permissions"], grant["groups"]):
        if not isinstance(values, list) or any(
                not isinstance(v, str) or not v.strip() or v.strip() != v for v in values):
            raise ValueError()
    return grant


async def lookup(subject, token, *, switch=False):
    from user_service.registration_ban_fixture import SUBJECT

    if subject == SUBJECT:
        return None
    operation = "tenant-switch-current" if switch else "host-setup"
    field = "grant" if switch else "membership"
    limit = 16384 if switch else 1024
    query = dict(subject=subject, tenant_id=TENANT, request_id=str(uuid4()))
    try:
        origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL", "")
        url = httpx.URL(origin)
        if origin != "http://plane:8000" and (
                url.scheme != "https" or not url.host or url.userinfo or url.path != "/" or url.query or url.fragment):
            raise ValueError()
    except (ValueError, httpx.InvalidURL):
        raise HTTPException(503, "Missing or invalid HYPERMESH_PLANE_URL or PLANE_SERVICE_URL",
                            headers=NO_STORE) from None
    try:
        headers = {"Authorization": "Bearer " + token, "X-Tenant-ID": TENANT, "Accept-Encoding": "identity"}
        async with asyncio.timeout(3), httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=3) as client:
            async with client.stream("POST", url.join("/api/v1/hypermesh/internal/user/" + operation),
                                     json=query, headers=headers) as reply:
                if reply.status_code != 200 or reply.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                raw = bytearray()
                async for chunk in reply.aiter_bytes(chunk_size=1024):
                    raw.extend(chunk)
                    if len(raw) > limit:
                        raise ValueError()
        data = json.loads(raw, object_pairs_hook=unique_fields)
        if (not isinstance(data, dict) or set(data) != {"tenant_id", "request_id", field}
                or data["tenant_id"] != TENANT or data["request_id"] != query["request_id"]):
            raise ValueError()
        if switch:
            return checked_grant(data[field])
        grant = data[field]
        if grant is not None and (
                not isinstance(grant, dict) or set(grant) != {"user_id", "organization_id"}
                or not all(isinstance(v, str) and UUID(v).int and str(UUID(v)) == v for v in grant.values())):
            raise ValueError()
        return grant
    except (ValueError, TimeoutError, httpx.InvalidURL, httpx.HTTPError, RecursionError):
        raise unavailable() from None


@host_reads.post("/host-setup")
@router.post("/host-setup")
async def setup(body: Setup, request: Request):
    token = authorize(request, body.tenant_id, body.subject)
    grant = await lookup(body.subject, token)
    return JSONResponse(None if grant is None else {"user_id": grant["user_id"]}, headers=NO_STORE)


@host_reads.post("/host-scope")
async def host_scope(body: Setup, request: Request):
    token = authorize(request, body.tenant_id, body.subject)
    return JSONResponse(await lookup(body.subject, token), headers=NO_STORE)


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


@router.post("/tenant-switch-current")
async def current(body: Switch, request: Request):
    token = authorize(request, body.tenant_id, body.user.sub, switch=True)
    if body.user.tenant_id not in (None, TENANT):
        raise HTTPException(403, "Invalid identity scope", headers=NO_STORE)
    grant = await lookup(body.user.sub, token, switch=True)
    return JSONResponse(grant, headers=NO_STORE)
