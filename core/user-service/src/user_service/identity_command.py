"""Request and caller contract for Auth identity commands."""
import hmac
import os
import uuid

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict
from auth_service.schemas import AuthMeResponse


class Command(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claims: dict | None = None
    user: AuthMeResponse | None = None
    tenant_id: uuid.UUID | None = None
    requested: list[str] | None = None
    subject: str | None = None
    email: str | None = None
    wallet_address: str | None = None
    command_id: uuid.UUID | None = None


def authenticate(request: Request):
    expected = os.environ.get('AUTH_IDENTITY_OWNER_TOKEN','')
    if not expected.strip():
        raise HTTPException(503,'AUTH_IDENTITY_OWNER_TOKEN is not configured')
    if not hmac.compare_digest(request.headers.get('Authorization','').encode(),('Bearer '+expected).encode()):
        raise HTTPException(401,'Auth-service identity credential required')
