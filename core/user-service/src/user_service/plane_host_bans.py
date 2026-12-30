"""Host-authority ban predicate for the database-free User process."""
from datetime import UTC, datetime
import hmac
import os
import re
from typing import Literal
from uuid import UUID

from controlplane_identity.startup import TEST_ISSUER
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from user_service.host_facts import Facts, Query, authenticate
from user_service.plane_host_tenant import tenant_activity
from user_service.plane_read import NO_STORE, plane_post
from user_service.scope_api import legacy_scope_guard

router = APIRouter(dependencies=[Depends(legacy_scope_guard)])
HOST_TENANT = UUID("8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d")
HOST_SUBJECT = UUID("b5c6ec59-ffbd-5516-b65d-90fa3c14a7e1")


async def predicate(query, caller, *, test_registration=False):
    result = await plane_post(query, caller, operation="active-ban", token_env_var="PLANE_USER_BANS_TOKEN",
                              unavailable="Host ban status unavailable", test_registration=test_registration)
    if (not isinstance(result, dict) or set(result) != {"tenant_id", "request_id", "banned"}
            or result["tenant_id"] != query["tenant_id"] or result["request_id"] != query["request_id"]
            or type(result["banned"]) is not bool):
        raise HTTPException(503, "Host ban status unavailable", headers=NO_STORE)
    return result["banned"]


@router.post("/internal/host-authority", response_model=Facts, dependencies=[Depends(authenticate)])
async def lookup(body: Query, request: Request, response: Response):
    if body.operation == "tenant-active":
        response.headers.update(NO_STORE)
        return await tenant_activity(body, request)
    if body.operation != "bans":
        raise HTTPException(503, "User Plane operations unavailable", headers=NO_STORE)
    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    query = body.model_dump(mode="json", include={"tenant_id", "request_id", "users", "groups", "devices"})
    banned = await predicate(query, request.headers["authorization"])
    response.headers.update(NO_STORE)
    return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation="bans",
                 observed_at=datetime.now(UTC), banned=banned)


class RegistrationQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: StrictInt = Field(ge=1, le=1)
    operation: Literal["bans"]
    tenant_id: UUID
    request_id: UUID
    users: list[UUID] = Field(min_length=1, max_length=2)
    groups: list[UUID] = Field(min_length=1, max_length=16)
    devices: list[UUID] = Field(max_length=0)


def registration_caller(request: Request):
    expected = os.getenv("HOST_IDENTITY_OWNER_TOKEN", "")
    plane = os.getenv("PLANE_USER_BANS_TOKEN", "")
    if (os.getenv("HYPERMESH_DEPLOYMENT_TIER") != "test"
            or os.getenv("KEYCLOAK_ISSUER") != TEST_ISSUER
            or os.getenv("USER_SCOPED_AUTHORITY_REQUIRED") != "1"
            or not re.fullmatch("[a-f0-9]{64}", expected)
            or not re.fullmatch("[a-f0-9]{64}", plane)
            or expected == plane):
        raise HTTPException(503, "TEST host ban authority unavailable", headers=NO_STORE)
    auth = request.headers.getlist("authorization")
    if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), ("Bearer " + expected).encode()):
        raise HTTPException(401, "Host identity service credential required", headers=NO_STORE)
    return auth[0]


@router.post("/internal/host-authority/bans", response_model=Facts, response_model_exclude_none=True)
async def registration_bans(body: RegistrationQuery, request: Request, response: Response,
                            caller: str = Depends(registration_caller)):
    if (body.tenant_id != HOST_TENANT or request.headers.getlist("x-tenant-id") != [str(HOST_TENANT)]
            or HOST_SUBJECT not in body.users or not body.request_id.int
            or not all(key.int for key in (*body.users, *body.groups))):
        raise HTTPException(403, "TEST host registration scope mismatch", headers=NO_STORE)
    return await staged_decision(body, response, caller)


class StartupQuery(RegistrationQuery):
    users: list[UUID] = Field(min_length=1, max_length=1)
    groups: list[UUID] = Field(max_length=0)


@router.post("/internal/host-authority/startup-bans", response_model=Facts, response_model_exclude_none=True)
async def startup_bans(body: StartupQuery, request: Request, response: Response,
                       caller: str = Depends(registration_caller)):
    from user_service.plane_startup_owner import PERSON, TENANT

    if (os.getenv("STARTUP_IDENTITY_ENABLED") != "1" or not body.request_id.int
            or str(body.tenant_id) != TENANT or request.headers.getlist("x-tenant-id") != [TENANT]
            or str(body.users[0]) != PERSON):
        raise HTTPException(403, "TEST startup scope mismatch", headers=NO_STORE)
    return await staged_decision(body, response, caller)


async def staged_decision(body: RegistrationQuery, response: Response, caller: str):
    query = body.model_dump(mode="json", exclude={"version", "operation"})
    banned = await predicate(query, caller, test_registration=True)
    response.headers.update(NO_STORE)
    return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation="bans",
                 observed_at=datetime.now(UTC), banned=banned)


class LabQuery(RegistrationQuery):
    users: list[UUID] = Field(min_length=1, max_length=1)
    groups: list[UUID] = Field(max_length=0)
    devices: list[UUID] = Field(min_length=1, max_length=1)


@router.post("/internal/host-authority/lab-bans", response_model=Facts, response_model_exclude_none=True)
async def lab_bans(body: LabQuery, request: Request, response: Response,
                   caller: str = Depends(registration_caller)):
    if (body.tenant_id != HOST_TENANT or request.headers.getlist("x-tenant-id") != [str(HOST_TENANT)]
            or body.users != [HOST_SUBJECT] or not body.request_id.int or not body.devices[0].int):
        raise HTTPException(403, "TEST lab device scope mismatch", headers=NO_STORE)
    return await staged_decision(body, response, caller)
