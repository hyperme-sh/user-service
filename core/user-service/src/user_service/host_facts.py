"""Shared host fact messages and purpose-bound caller authentication."""
from datetime import datetime
import hmac
import os
from pathlib import Path
import re
import uuid
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator


class Query(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: Literal[1] = 1
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    operation: Literal['tenant-active','member','bans']
    subject: str | None = Field(default=None,max_length=512)
    users: list[uuid.UUID] = Field(default_factory=list,max_length=16)
    groups: list[uuid.UUID] = Field(default_factory=list,max_length=16)
    devices: list[uuid.UUID] = Field(default_factory=list,max_length=16)

    @model_validator(mode='after')
    def scoped(self):
        if self.operation=='member':
            if not self.subject or not self.subject.strip() or self.users or self.groups or self.devices:
                raise ValueError('Membership requires only a verified subject')
        elif self.subject is not None:
            raise ValueError('Subject is only valid for membership')
        if self.operation=='tenant-active' and (self.users or self.groups or self.devices):
            raise ValueError('Tenant status accepts no subject inventory')
        return self

class Member(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: uuid.UUID
    email: str
    is_active: StrictBool
    keycloak_sub: str
    group_ids: list[uuid.UUID]
    host_group: StrictBool

class Facts(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: Literal[1] = 1
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    operation: Literal['tenant-active','member','bans']
    observed_at: datetime
    active: StrictBool | None = None
    member: Member | None = None
    banned: StrictBool | None = None


def authenticate(request: Request):
    # This purpose key does not authorize the identity command/write router.
    path=os.environ.get('HOST_IDENTITY_OWNER_TOKEN_FILE','')
    try:expected=Path(path).read_text().strip() if path else ''
    except (OSError,UnicodeError):raise HTTPException(503,'Host authority credential unavailable') from None
    if not re.fullmatch('[a-f0-9]{64}',expected):raise HTTPException(503,'Host authority credential unavailable')
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not hmac.compare_digest(headers[0].encode(), ("Bearer " + expected).encode()):
        raise HTTPException(401,'Host identity service credential required')
