"""Purpose-authenticated, read-only current key-owner authority facts."""
from datetime import UTC, datetime
import hmac
import os
from pathlib import Path
import re
import stat
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import text

from user_service.fixture_bootstrap import S3RCH_TEST_TENANT
from user_service.startup_identity import startup_scope_identity
from user_service.scoped_authority import active_tenant, actor_active, allowed, tenant_network
from user_service.network_key_policy import (
    S3RCH_SITE_OPERATION,
    S3RCH_SITE_SCOPES,
    deployment_service_key_allowed,
    network_service_key_allowed,
    s3rch_site_key_allowed,
)

router=APIRouter(prefix='/internal/key-authority')

# Exact Infra-declared owner and tenant from the sealed test-reset-v1 roster.
PORTAL_TEST_TENANT=uuid.UUID('8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d')
PORTAL_TEST_NETWORK_OWNER='4d2bcb10-9115-5ffc-8c73-f4c6c5ac410b'
S3RCH_TEST_NETWORK_OWNER='5d47f239-d9ba-5784-a722-205fa9766d89'

PORTAL_FLAGS_TENANT = uuid.uuid5(PORTAL_TEST_TENANT, 'portal-flags-isolation')
PORTAL_FLAGS_WORKLOAD = str(uuid.uuid5(PORTAL_FLAGS_TENANT, 'portal-flags-credential-owner'))
PORTAL_FLAGS_SCOPES = (
    {'storage:experiments:portal:cache:read'},
    {'storage:experiments:portal:outbox:read', 'storage:experiments:portal:outbox:write'},
)


def portal_flags_workload_allowed(body):
    return (
        os.environ.get('USER_TEST_PORTAL_FLAGS_KEY_AUTHORITY') == '1'
        and body.generation == 'test-reset-v1'
        and body.tenant_id == PORTAL_FLAGS_TENANT
        and body.subject == PORTAL_FLAGS_WORKLOAD
        and body.network_id == 'hyperme.sh'
        and body.scope_kind == 'network'
        and body.organization_id is None
        and body.operation in ('mint', 'manage', 'use')
        and body.purpose == 'service'
        and body.deployment_operation is None
        and len(body.scopes) == len(set(body.scopes))
        and set(body.scopes) in PORTAL_FLAGS_SCOPES
    )


class Query(BaseModel):
    model_config=ConfigDict(extra='forbid')
    version: Literal[1]=1
    request_id: uuid.UUID
    subject: str=Field(min_length=1,max_length=512)
    tenant_id: uuid.UUID
    network_id: str=Field(min_length=1,max_length=255)
    organization_id: uuid.UUID | None=None
    scope_kind: Literal['organization','network']
    generation: str=Field(min_length=1,max_length=128)
    manifest_sha256: str=Field(pattern='^[a-f0-9]{64}$')
    operation: Literal['read','mint','manage','use']
    purpose: Literal['renter','ir','service'] | None=None
    scopes: list[str]=Field(default_factory=list,max_length=32)
    # s3rch-site selects mint authorization only. API Keys persists an ordinary
    # owner binding with a null database rotation operation.
    deployment_operation: Literal['contacts','squad-roster','s3rch-site'] | None=None

    @model_validator(mode='after')
    def exact_target(self):
        if (self.scope_kind=='organization')!=(self.organization_id is not None):
            raise ValueError('Exact authority target required')
        if (self.operation=='read')!=(self.purpose is None):
            raise ValueError('Key purpose required outside inventory reads')
        if self.deployment_operation is not None and (self.scope_kind != 'network' or self.purpose != 'service'):
            raise ValueError('Deployment operation requires a network service key')
        if any(not s or len(s)>128 for s in self.scopes):
            raise ValueError('Bounded key scope required')
        return self


def authenticate(request: Request):
    try:
        path=os.environ.get('API_KEYS_AUTHORITY_TOKEN_FILE','')
        if not path:raise ValueError()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode&0o077 or info.st_uid not in (0,os.geteuid()):raise ValueError()
            with os.fdopen(fd,'r',closefd=False) as stream:secret=stream.read(65)
        finally:os.close(fd)
        if not re.fullmatch('[a-f0-9]{64}',secret):raise ValueError()
    except (OSError,UnicodeError,ValueError):
        raise HTTPException(503,'Key authority credential unavailable') from None
    if not hmac.compare_digest(request.headers.get('Authorization','').encode(),('Bearer '+secret).encode()):
        raise HTTPException(401,'API key service credential required')


@router.post('',dependencies=[Depends(authenticate)])
async def lookup(body: Query,request: Request,response: Response):
    response.headers['Cache-Control']='no-store'
    if request.headers.get('X-Tenant-ID')!=str(body.tenant_id):
        raise HTTPException(403,'Tenant differs from the key authority query')
    async with request.app.state.session_maker() as session,session.begin():
        await session.execute(text('SET TRANSACTION READ ONLY'))
        if body.generation == 'startup-v1':
            identity = await startup_scope_identity(session, body.tenant_id, body.subject)
            seal = identity[1:] if identity else None
        else:
            seal = (await session.execute(
                text('SELECT generation,manifest_sha256 FROM authority_fixture_generation')
            )).one_or_none()
        if seal is None or tuple(seal) != (body.generation, body.manifest_sha256):
            raise HTTPException(403,'Current authority generation required')
        valid=(not body.subject.startswith('apikey:') and await active_tenant(session,body.tenant_id)
               and await tenant_network(session,body.tenant_id)==body.network_id)
        admin=False;decision=False
        if valid and body.scope_kind=='organization' and not body.scopes:
            target=dict(subject=body.subject,tenant=body.tenant_id,organization=body.organization_id)
            admin=await allowed(session,action='organization.admin',**target)
            if body.operation=='read' or (body.operation=='manage' and body.purpose=='renter'):
                decision=await allowed(session,action='organization.read',**target)
            elif body.purpose=='renter':
                decision=await allowed(session,action='lease.purchase',**target)
            else:decision=admin
        elif valid and body.subject == PORTAL_FLAGS_WORKLOAD:
            decision = portal_flags_workload_allowed(body)
        elif valid and body.scope_kind=='network':
            admin=(await actor_active(session,body.tenant_id,body.subject)
                   and await allowed(session,subject=body.subject,action='network.admin',network=body.network_id))
            if (body.deployment_operation == S3RCH_SITE_OPERATION
                    or (S3RCH_SITE_SCOPES - {"oracles:attest"}).intersection(body.scopes)):
                decision = admin and s3rch_site_key_allowed(
                    body.tenant_id, body.network_id, body.purpose, body.scopes,
                    body.operation, body.deployment_operation,
                )
            elif body.deployment_operation is not None:
                decision = admin and deployment_service_key_allowed(
                    body.network_id, body.purpose, body.scopes, body.deployment_operation,
                )
            else:
                decision=admin and (body.operation=='read' or (
                    network_service_key_allowed(
                        body.network_id, body.purpose, body.scopes,
                        canonical_s3rch_test=str(body.tenant_id) == S3RCH_TEST_TENANT['id'],
                        allow_test_owner_chain=(
                            body.subject == S3RCH_TEST_NETWORK_OWNER
                            and body.generation == 'test-reset-v1'
                            and body.operation in ('manage', 'use')
                        ),
                        canonical_portal_test=(
                            body.tenant_id == PORTAL_TEST_TENANT
                            and body.subject == PORTAL_TEST_NETWORK_OWNER
                            and body.generation == 'test-reset-v1'
                        ),
                    )))
    return {**body.model_dump(mode='json', exclude={'deployment_operation'} if body.deployment_operation is None else None),'allowed':bool(decision),'org_admin':bool(admin and body.scope_kind=='organization'),
            'observed_at':datetime.now(UTC).isoformat()}


@router.get('/capabilities',dependencies=[Depends(authenticate)])
async def capabilities():
    """Stable protocol metadata, independent of image/revision identities."""
    return {'api_key_authority_version':1}
