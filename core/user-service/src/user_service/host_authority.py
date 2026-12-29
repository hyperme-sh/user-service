"""Read-only host identity facts, owned by User and scoped to one tenant."""
from datetime import UTC, datetime
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from controlplane_tenancy.tenant_guc import set_current_tenant_id_guc
from controlplane_tenancy.tenant_membership import get_tenant_membership_row, get_tenant_role_group_ids, get_active_tenant_role_member
from operator_ban_store import active_ban

from user_service import registration_ban_fixture
from user_service.host_facts import Facts, Member, Query, authenticate
from user_service.scope_api import legacy_scope_guard
from user_service.plane_read import NO_STORE, plane_post

router = APIRouter(prefix='/internal/host-authority',dependencies=[Depends(legacy_scope_guard)])


async def tenant_activity(body: Query, request: Request):
    from user_service.authority_routes import enabled

    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    query = dict(tenant_id=str(body.tenant_id), request_id=str(body.request_id), scoped=enabled())
    unavailable = "Host tenant status unavailable"
    data = await plane_post(query, request.headers["authorization"], operation="host-tenant",
                            token_env_var="PLANE_USER_HOST_TENANT_TOKEN", unavailable=unavailable)
    if (not isinstance(data, dict) or set(data) != {*query, "active"}
            or data["scoped"] is not query["scoped"]
            or data["tenant_id"] != query["tenant_id"] or data["request_id"] != query["request_id"]
            or (type(data["active"]) is not bool and (query["scoped"] or data["active"] is not None))):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return data["active"]


@router.post('',response_model=Facts,dependencies=[Depends(authenticate)])
async def lookup(body: Query, request: Request, response: Response):
    response.headers['Cache-Control']='no-store'
    if body.operation == "tenant-active":
        active = await tenant_activity(body, request)
        return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation=body.operation,
                     observed_at=datetime.now(UTC), active=active)
    if request.headers.get('X-Tenant-ID')!=str(body.tenant_id):
        raise HTTPException(403,'Tenant header must match the identity query')
    result=Facts(request_id=body.request_id,tenant_id=body.tenant_id,operation=body.operation,observed_at=datetime.now(UTC))
    async with request.app.state.session_maker() as session:
        async with session.begin():
            await session.execute(text('SET TRANSACTION READ ONLY'))
            await set_current_tenant_id_guc(session,body.tenant_id)
            if body.operation=='member':
                is_fixture = body.subject == registration_ban_fixture.SUBJECT
                if is_fixture and not registration_ban_fixture.configured_manifest():
                    return result
                row=await get_tenant_membership_row(session,body.tenant_id,keycloak_sub=body.subject)
                if row is not None and row.keycloak_sub==body.subject:
                    from user_service.authority_routes import enabled
                    if is_fixture:
                        from user_service.identity_host_setup import authorize_host_setup
                        host = await authorize_host_setup(body.subject, body.tenant_id, session)
                        if host is None or host.user_id != row.id:
                            return result
                        ids = [registration_ban_fixture.GROUP]
                    else:
                        ids=await get_tenant_role_group_ids(session,body.tenant_id,user_id=row.id,role='host')
                        host=await get_active_tenant_role_member(session,body.tenant_id,keycloak_sub=body.subject,role='host')
                        if enabled():
                            from user_service.scoped_authority import actor_active
                            from user_service.identity_host_setup import authorize_host_setup
                            if not await actor_active(session,body.tenant_id,body.subject):
                                return result
                            host=await authorize_host_setup(body.subject,body.tenant_id,session)
                    result.member=Member(id=row.id,email=row.email or '',is_active=bool(row.is_active),
                        keycloak_sub=row.keycloak_sub,group_ids=list(ids),host_group=host is not None)
            else:
                result.banned=await active_ban(session,body.tenant_id,users=body.users,groups=body.groups,devices=body.devices)
    return result


class OrganizationQuery(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: Literal[1] = 1
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    subject: str = Field(min_length=1,max_length=512)


@router.post('/organization',dependencies=[Depends(authenticate)])
async def organization(body: OrganizationQuery,request: Request,response: Response):
    from user_service.authority_routes import enabled
    from user_service.identity_host_setup import authorize_host_organization
    if not enabled():
        raise HTTPException(503,'Scoped host organization authority is not activated')
    if request.headers.get('X-Tenant-ID')!=str(body.tenant_id):
        raise HTTPException(403,'Tenant header must match the organization query')
    response.headers['Cache-Control']='no-store'
    async with request.app.state.session_maker() as session,session.begin():
        await session.execute(text('SET TRANSACTION READ ONLY'))
        grant=await authorize_host_organization(body.subject,body.tenant_id,session)
        if grant is None:
            raise HTTPException(403,'Current configured host organization required')
    return {**body.model_dump(mode='json'),'user_id':str(grant.user_id),
        'organization_id':str(grant.organization_id),'observed_at':datetime.now(UTC).isoformat()}
