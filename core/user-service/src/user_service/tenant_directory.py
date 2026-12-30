"""Validate the Plane page against the authorized tenant and request."""
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt

from user_service.domain.dtos import UserListPage, UserResponse
from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Tenant directory unavailable"


class DirectoryUser(UserResponse):
    model_config = ConfigDict(extra="forbid")
    is_active: StrictBool
    deleted_at: None
    sociacl_attributes: dict | None
    role_id: UUID | None


class DirectoryPage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    q: str | None
    limit: StrictInt
    offset: StrictInt
    items: list[DirectoryUser]
    total: StrictInt


async def list_users(tenant_id: UUID, limit: int, offset: int, q: str | None) -> UserListPage:
    query = dict(tenant_id=str(tenant_id), limit=limit, offset=offset, q=q)
    raw = await plane_post(query, None, operation="tenant-users", token_env_var="PLANE_USER_TENANT_DIRECTORY_TOKEN",
                           unavailable=UNAVAILABLE, max_bytes=8 * 1024 * 1024)
    try:
        page = DirectoryPage.model_validate(raw)
        if (page.tenant_id != str(tenant_id) or page.q != q or page.offset != offset or page.limit != limit
                or page.total < 0 or len(page.items) != min(limit, max(0, page.total - offset))
                or any(item.tenant_id != tenant_id for item in page.items)
                or len({item.id for item in page.items}) != len(page.items)):
            raise ValueError()
        return UserListPage(items=page.items, total=page.total, limit=limit, offset=offset)
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None
