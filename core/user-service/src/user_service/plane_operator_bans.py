"""Database-free operator commands. Plane verifies the original tenant session."""
import asyncio
import json
import os
import re
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, field_validator

from api.domain.operator.bans import BanRecord
from user_service.plane_read import NO_STORE, plane_post, unique_fields
from user_service.scope_api import legacy_scope_guard

router = APIRouter(prefix="/operator/bans", dependencies=[Depends(legacy_scope_guard)])
Kind = Literal["user", "group", "device"]


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=2000)
    email: str | None = None

    @field_validator("reason")
    @classmethod
    def require_reason(cls, value):
        if not value.strip():
            raise ValueError("Reason required")
        return value.strip()


class Create(Change):
    subject_kind: Kind
    subject_id: UUID
    subject_label: str | None = Field(default=None, max_length=512)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    tenant_id: UUID
    subject_kind: Kind
    subject_id: UUID
    subject_label: str | None
    reason: str
    created_by: str = Field(min_length=1)
    created_at: AwareDatetime
    lifted_at: AwareDatetime | None
    lifted_by: str | None
    lift_reason: str | None


def credentials(request):
    auth = request.headers.getlist("authorization")
    match = re.fullmatch(r"(?i:Bearer) ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", auth[0]) if len(auth) == 1 else None
    if not match:
        raise HTTPException(401, "Tenant session required", headers=NO_STORE)
    tenants = request.headers.getlist("x-tenant-id")
    try:
        tenant = UUID(tenants[0]) if len(tenants) == 1 else None
        if not tenant or not tenant.int or str(tenant) != tenants[0]:
            raise ValueError()
    except ValueError:
        raise HTTPException(400, "One canonical tenant required", headers=NO_STORE) from None
    return tenant, match[1]


async def send(tenant, session, payload, ban_id: UUID | None):
    token = os.getenv("PLANE_USER_BAN_WRITE_TOKEN", "").strip()
    url = httpx.URL((os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or "").strip())
    if (not token or token in (session, os.getenv("PLANE_USER_BANS_TOKEN", "").strip())
            or url.scheme != "https" or not url.host or url.userinfo or url.path != "/"
            or url.query or url.fragment):
        raise ValueError()
    path = "/api/v1/hypermesh/internal/user/bans"
    if ban_id is not None:
        path += f"/{UUID(int=ban_id.int)}/lift"
    endpoint = url.copy_with(path=path)
    headers = {"Authorization": "Bearer " + token, "X-Operator-Session": session,
               "X-Tenant-ID": str(tenant), "Accept-Encoding": "identity"}
    async with asyncio.timeout(5), httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=5) as client:
        async with client.stream("POST", endpoint,
                                 json=payload, headers=headers) as reply:
            if reply.status_code in (403, 404 if ban_id else 409):
                raise HTTPException(reply.status_code, "Ban change refused", headers=NO_STORE)
            if reply.status_code != 200 or reply.headers.get("content-encoding", "identity") != "identity":
                raise ValueError()
            data = bytearray()
            async for chunk in reply.aiter_bytes(chunk_size=4096):
                if len(data) + len(chunk) > 32768:
                    raise ValueError()
                data.extend(chunk)
    return Record.model_validate(json.loads(data, object_pairs_hook=unique_fields))


async def change(body, request, ban_id=None):
    tenant, session = credentials(request)
    if body.email is not None:
        raise HTTPException(503, "Ban notifications unavailable", headers=NO_STORE)
    payload = dict(body.model_dump(mode="json", exclude={"email"}), tenant_id=str(tenant))
    try:
        row = await send(tenant, session, payload, ban_id)
        if row.tenant_id != tenant or not row.id.int or not row.subject_id.int:
            raise ValueError()
        if ban_id:
            if row.id != ban_id or not row.lifted_at or not row.lifted_by or row.lift_reason != body.reason:
                raise ValueError()
        elif (row.subject_kind != body.subject_kind or row.subject_id != body.subject_id
              or row.reason != body.reason or row.subject_label != body.subject_label
              or (row.lifted_at, row.lifted_by, row.lift_reason) != (None, None, None)):
            raise ValueError()
    except (ValueError, TimeoutError, httpx.InvalidURL, httpx.HTTPError, RecursionError):
        raise HTTPException(503, "Ban change unavailable", headers=NO_STORE) from None
    return JSONResponse(dict(row.model_dump(mode="json"), active=not ban_id, notice=None),
                        status_code=200 if ban_id else 201, headers=NO_STORE)


@router.post("", status_code=201)
async def create(body: Create, request: Request):
    return await change(body, request)


@router.post("/{ban_id}/lift")
async def lift(ban_id: UUID, body: Change, request: Request):
    return await change(body, request, ban_id)


class HistoryPage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    items: list[Record] = Field(max_length=100)
    more: StrictBool


def _append_page(page, query, items, seen, previous):
    if str(page.tenant_id) != query["tenant_id"] or (page.more and len(page.items) != 100):
        raise ValueError()
    if previous and not page.items:
        raise ValueError()
    for row in page.items:
        position = (row.created_at, row.id)
        if (row.tenant_id != page.tenant_id or row.id in seen
                or query["subject_kind"] not in (None, row.subject_kind)
                or query["subject_id"] not in (None, str(row.subject_id))
                or (previous is not None and position <= previous)):
            raise ValueError()
        previous = position
        seen.add(row.id)
        items.append(BanRecord(**row.model_dump()).public())
    return previous


async def history(tenant, session, kind, subject):
    if not session:
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    query = dict(tenant_id=str(tenant), subject_kind=kind, subject_id=str(subject) if subject else None)
    unavailable = "Ban history unavailable"
    items = []
    seen = set()
    previous = None
    try:
        async with asyncio.timeout(15):
            while True:
                data = await plane_post(
                    query, None, operation="bans/history", token_env_var="PLANE_USER_BAN_HISTORY_TOKEN",
                    operator_session=session, unavailable=unavailable, max_bytes=4 * 1024 * 1024,
                    errors={403: "Current network administrator required"},
                )
                page = HistoryPage.model_validate(data)
                previous = _append_page(page, query, items, seen, previous)
                if not page.more:
                    return {"items": items}
                cursor = page.items[-1].model_dump(mode="json", include={"id", "created_at"})
                query = dict(query, after=cursor)
    except (ValueError, TimeoutError):
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
