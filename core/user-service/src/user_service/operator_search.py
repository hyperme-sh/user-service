"""Validate the Plane user page and its tenant-scoped active bans."""
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from api.domain.operator.bans import BanRecord
from user_service.domain.dtos import UserResponse
from user_service.plane_operator_bans import Record
from user_service.plane_read import NO_STORE, plane_post


class Member(UserResponse):
    model_config = ConfigDict(extra="forbid")
    is_active: StrictBool
    deleted_at: None = Field(...)
    sociacl_attributes: dict | None = Field(...)
    role_id: UUID | None = Field(...)
    active_ban: Record | None


class Page(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    q: str | None
    limit: StrictInt
    offset: StrictInt
    total: StrictInt = Field(ge=0)
    items: list[Member]


def _public(member, tenant):
    if member.tenant_id != tenant:
        raise ValueError()
    payload = member.model_dump(mode="json", exclude={"active_ban"})
    ban = member.active_ban
    if ban is not None and (
        ban.tenant_id != tenant or ban.subject_kind != "user" or ban.subject_id != member.id
        or ban.lifted_at is not None or ban.lifted_by is not None or ban.lift_reason is not None
    ):
        raise ValueError()
    payload["active_ban"] = BanRecord(**ban.model_dump()).public() if ban else None
    return payload


async def search(tenant, session, q, limit, offset):
    if not session:
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    unavailable = "Operator directory unavailable"
    data = await plane_post(
        dict(tenant_id=str(tenant), q=q, limit=limit, offset=offset), None,
        operation="operator/users", token_env_var="PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
        operator_session=session, unavailable=unavailable, max_bytes=8 * 1024 * 1024,
        errors={403: "Current network administrator required"},
    )
    try:
        page = Page.model_validate(data)
        if ((page.tenant_id, page.q, page.limit, page.offset) != (tenant, q, limit, offset)
                or len(page.items) != min(limit, max(0, page.total - offset))
                or len({row.id for row in page.items}) != len(page.items)):
            raise ValueError()
        items = [_public(row, tenant) for row in page.items]
    except ValueError:
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
    return dict(items=items, total=page.total, limit=limit, offset=offset)
