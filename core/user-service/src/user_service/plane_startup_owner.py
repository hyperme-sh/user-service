"""TEST-only startup operations. Plane owns every persistent read and write."""
import asyncio
from datetime import UTC, datetime
import hmac
import json
import os
from pathlib import Path
from uuid import UUID, uuid5

from controlplane_identity.startup import TEST_ISSUER, fingerprint, load, read_private
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field

from user_service import key_facts, plane_key_owner
from user_service.plane_read import NO_STORE, unique_fields

router = APIRouter()
startup_router = APIRouter()
TENANT = "5554b4d4-13c6-56d8-82b5-8502cb6fa20f"
PERSON = "994162c8-c946-59c5-8850-004b0dbe6e18"
ORGANIZATION = uuid5(UUID(TENANT), "startup-nightly-organization:hyperme.sh")
LEASE = str(uuid5(UUID(TENANT), "startup-nightly-lease:hyperme.sh"))
CONTROL = "dc0c18ce-4f02-5cf7-9a0b-240d465d1ce9"
CONTROL_ORG = UUID("d7413821-719a-56e3-a95c-cd7abf4ee8be")
CONTROL_PERSON = "b24cd3a7-1c56-5504-8f67-6aa93f6f21e4"
CONTROL_GENERATION = "gateway-control-v1"
WRITER = "USER_STARTUP_TOKEN"
READER = "USER_STARTUP_READ_TOKEN"
BINDER = "AUTH_IDENTITY_OWNER_TOKEN"
PLANE = "PLANE_USER_STARTUP_TOKEN"
KEYS = "API_KEYS_AUTHORITY_TOKEN_FILE"


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mapping_sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Bind(Command):
    subject: str = Field(min_length=1, max_length=255)


class Scope(Bind):
    tenant_id: UUID
    organization_id: UUID


def unavailable():
    return HTTPException(503, "TEST startup unavailable", headers=NO_STORE)


def token(name):
    path = os.getenv(name + "_FILE")
    if path is None:
        return os.getenv(name, "")
    raw = read_private(Path(path))
    if len(raw) > 16384:
        raise ValueError()
    return raw.decode("ascii").rstrip("\n")


def require_enabled():
    if (os.getenv("KEYCLOAK_ISSUER") != TEST_ISSUER
            or os.getenv("STARTUP_IDENTITY_ENABLED") != "1"):
        raise unavailable()


def authorize(request, *allowed, tenant=TENANT):
    require_enabled()
    try:
        tokens = {name: token(name) for name in (WRITER, READER, BINDER, PLANE)}
        if KEYS in allowed or os.getenv(KEYS):
            tokens[KEYS] = key_facts.credential()
        active = [value for value in tokens.values() if value]
        if not tokens[PLANE] or len(set(active)) != len(active):
            raise ValueError()
    except (OSError, ValueError):
        raise unavailable() from None
    auth = request.headers.getlist("authorization")
    if len(auth) != 1 or not any(tokens[name] and hmac.compare_digest(
            auth[0].encode(), ("Bearer " + tokens[name]).encode()) for name in allowed):
        raise HTTPException(401, "Scoped credential required", headers=NO_STORE)
    tenants = request.headers.getlist("x-tenant-id")
    if (tenants or (KEYS in allowed and request.method == "POST")) and tenants != [tenant]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    return tokens[PLANE]


def configuration(digest, *, mismatch=409):
    try:
        config = load(Path(os.getenv("STARTUP_IDENTITY_CONFIG_FILE", "")))
        binding = config["binding"]
        if (binding["version"] != 2 or config["owner"]["tenant_id"] != TENANT
                or binding["oidc"]["broker_subject"] != PERSON
                or binding["oidc"]["subject"] != "96259cb6-a67f-5d78-83ec-8f1cabc0eb44"
                or config["owner"]["broker"]["audience"] != "controlplane-frontend"
                or any(org["tenant_id"] != TENANT
                       or org["organization_id"] != str(uuid5(UUID(TENANT), "startup-nightly-organization:" + slug))
                       for slug, org in binding["organizations"].items())):
            raise ValueError()
    except (OSError, ValueError):
        raise unavailable() from None
    if fingerprint(config) != digest:
        raise HTTPException(mismatch, "Startup configuration differs", headers=NO_STORE)
    return config


async def send(operation, body, credential):
    try:
        origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL", "")
        url = httpx.URL(origin)
        if origin != "http://plane:8000" and (
                url.scheme != "https" or not url.host or url.userinfo or url.path != "/" or url.query or url.fragment):
            raise ValueError()
        endpoint = url.copy_with(path="/api/v1/hypermesh/internal/user/startup/" + operation)
        headers = {"Authorization": "Bearer " + credential, "X-Tenant-ID": body["tenant_id"] if operation == "scope" else TENANT, "Accept-Encoding": "identity"}
        async with asyncio.timeout(5), httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=5) as client:
            async with client.stream("POST", endpoint, headers=headers, json=body) as response:
                if response.status_code in (403, 409):
                    raise HTTPException(response.status_code, "Startup request refused", headers=NO_STORE)
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                data = bytearray()
                async for part in response.aiter_bytes(chunk_size=4096):
                    if len(data) + len(part) > 16384:
                        raise ValueError()
                    data.extend(part)
        return json.loads(data, object_pairs_hook=unique_fields)
    except (httpx.InvalidURL, httpx.HTTPError, ValueError, TimeoutError, RecursionError):
        raise unavailable() from None


async def person(operation, command, credential):
    config = configuration(command.mapping_sha256)
    subject = config["binding"]["oidc"]["broker_subject"]
    if operation == "bind" and command.subject != subject:
        raise HTTPException(409, "Subject mismatch", headers=NO_STORE)
    result = await send(operation, command.model_dump(mode="json"), credential)
    expected = dict(mapping_sha256=command.mapping_sha256, person_id=subject, broker_subject=subject, status="bound")
    if operation != "bind":
        if (not isinstance(result, dict) or type(result.get("schema_version")) is not int
                or result.get("broker_subject") not in (None, subject)):
            raise unavailable()
        organizations = [dict(slug=slug, id=org["organization_id"], tenant_id=TENANT, roles=org["roles"])
                         for slug, org in sorted(config["binding"]["organizations"].items())]
        expected.update(schema_version=1, tenant_id=TENANT, network_id=config["owner"]["network_id"],
                        organizations=organizations, status="reconciled", broker_subject=result.get("broker_subject"))
    if result != expected:
        raise unavailable()
    return JSONResponse(expected, headers=NO_STORE)


@startup_router.post("/startup/reconcile")
async def reconcile(command: Command, request: Request):
    return await person("reconcile", command, authorize(request, WRITER))


@startup_router.post("/startup/status")
async def status(command: Command, request: Request):
    return await person("status", command, authorize(request, WRITER, READER))


@startup_router.post("/startup/bind")
async def bind(command: Bind, request: Request):
    return await person("bind", command, authorize(request, BINDER))


def control_selection(command):
    return (str(command.tenant_id) == CONTROL and command.organization_id == CONTROL_ORG
            and command.subject == CONTROL_PERSON)


async def membership(config, command, credential):
    control = control_selection(command)
    if not control and (str(command.tenant_id) != TENANT or command.subject != config["binding"]["oidc"]["broker_subject"]
            or not any(org["organization_id"] == str(command.organization_id)
                       for org in config["binding"]["organizations"].values())):
        return None
    payload = command.model_dump(mode="json")
    result = await send("scope", payload, credential)
    if result is None:
        return None
    if (not isinstance(result, dict) or result.get("role") not in ("admin", "member")
            or (control and (result.get("role") != "member" or result.get("startup_lease_id") is not None))
            or result.get("can_purchase") is not False
            or result.get("startup_lease_id") not in (None, LEASE)
            or (result.get("startup_lease_id") and command.organization_id != ORGANIZATION)):
        raise unavailable()
    payload["manifest_sha256"] = payload.pop("mapping_sha256")
    payload.update(user_id=command.subject, generation=CONTROL_GENERATION if control else "startup-v1",
                   network_id=config["owner"]["network_id"],
                   role=result["role"], can_purchase=False, startup_lease_id=result.get("startup_lease_id"))
    if payload != result:
        raise unavailable()
    return payload


@startup_router.post("/startup/scope")
async def scope(command: Scope, request: Request):
    credential = authorize(request, READER, tenant=CONTROL if control_selection(command) else TENANT)
    result = await membership(configuration(command.mapping_sha256), command, credential)
    if result:
        del result["startup_lease_id"]
    return JSONResponse(result, headers=NO_STORE)


router.include_router(startup_router)


@router.get("/key-authority/capabilities")
async def capabilities(request: Request):
    if plane_key_owner.production():
        plane_key_owner.authenticate(request)
    else:
        authorize(request, KEYS)
    return JSONResponse({"api_key_authority_version": 1}, headers=NO_STORE)


@router.post("/key-authority")
async def key_authority(body: key_facts.Query, request: Request):
    if plane_key_owner.production():
        return await plane_key_owner.lookup(body, request)
    return await startup_key_authority(body, request)


async def startup_key_authority(body: key_facts.Query, request: Request):
    if plane_key_owner.production():
        raise unavailable()
    control = control_selection(body)
    credential = authorize(request, KEYS, tenant=CONTROL if control else TENANT)
    generation = CONTROL_GENERATION if control else "startup-v1"
    if (body.scope_kind != "organization" or body.scopes
            or body.generation != generation or body.purpose not in (None, "renter")):
        raise HTTPException(403, "Startup renter authority required", headers=NO_STORE)
    config = configuration(body.manifest_sha256, mismatch=403)
    if (body.network_id != config["owner"]["network_id"]
            or (not control and body.subject != config["binding"]["oidc"]["broker_subject"])):
        raise HTTPException(403, "Startup identity mismatch", headers=NO_STORE)
    command = Scope(mapping_sha256=body.manifest_sha256, subject=body.subject,
                    tenant_id=body.tenant_id, organization_id=body.organization_id)
    member = await membership(config, command, credential)
    if member is None:
        raise HTTPException(403, "Current membership required", headers=NO_STORE)
    result = body.model_dump(mode="json", exclude={"deployment_operation"})
    if control:
        allowed = (body.deployment_operation is None and
                   ((body.operation == "read" and body.purpose is None)
                    or (body.operation in ("mint", "use") and body.purpose == "renter")))
        result.update(allowed=allowed, org_admin=False, observed_at=datetime.now(UTC).isoformat())
        return JSONResponse(result, headers=NO_STORE)
    # Inventory remains readable for the other declared organizations so that
    # the scheduler can confirm isolation. Only the existing TEST lease can
    # authorize a renter key, never a purchase or another organization's key.
    lease_bound = (body.organization_id == ORGANIZATION and member["startup_lease_id"] == LEASE
                   and member["role"] == "admin")
    result.update(allowed=body.operation == "read" or lease_bound,
                  org_admin=member["role"] == "admin", observed_at=datetime.now(UTC).isoformat())
    return JSONResponse(result, headers=NO_STORE)
