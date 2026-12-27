"""Shared key authority messages and purpose-bound credential."""
import hmac
import os
import re
import stat
from typing import Literal
import uuid

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator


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


def credential():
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
    return secret


def authenticate(request: Request):
    secret = credential()
    if not hmac.compare_digest(request.headers.get('Authorization','').encode(),('Bearer '+secret).encode()):
        raise HTTPException(401,'API key service credential required')
