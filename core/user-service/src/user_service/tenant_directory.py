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


async def change_role(tenant_id: UUID, user_id: UUID, role_id: UUID, operation: str) -> UserResponse:
    query = dict(tenant_id=str(tenant_id), user_id=str(user_id), role_id=str(role_id), operation=operation)
    conflict = ("User already has this role assigned" if operation == "assign"
                else "User does not have this role assigned")
    unavailable = "Tenant role change unavailable"
    try:
        raw = await plane_post(
            query, None, operation="tenant-role", token_env_var="PLANE_USER_TENANT_ROLE_TOKEN",
            unavailable=unavailable, max_bytes=1024 * 1024,
            errors={404: "User not found", 409: conflict, 424: "Role not found"},
        )
    except HTTPException as exc:
        if exc.status_code == 424:
            raise HTTPException(404, "Role not found", headers=NO_STORE) from None
        raise
    try:
        if (not isinstance(raw, dict) or set(raw) != {*query, "user"}
                or any(raw[key] != value for key, value in query.items())):
            raise ValueError()
        user = DirectoryUser.model_validate(raw["user"])
        if (user.tenant_id != tenant_id or user.id != user_id
                or user.role_id != (role_id if operation == "assign" else None)):
            raise ValueError()
        return user
    except ValueError:
        raise HTTPException(503, unavailable, headers=NO_STORE) from None


async def find_profile(tenant_id: UUID, subject: str, *, caller: str | None = None) -> UserResponse | None:
    query = dict(tenant_id=str(tenant_id), subject=subject)
    raw = await plane_post(
        query, caller, operation="tenant-profile", token_env_var="PLANE_USER_TENANT_DIRECTORY_TOKEN",
        unavailable=UNAVAILABLE, max_bytes=1024 * 1024, errors={403: "Current active tenant required"},
    )
    try:
        if (not isinstance(raw, dict) or set(raw) != {*query, "user"}
                or any(raw[key] != value for key, value in query.items())):
            raise ValueError()
        if raw["user"] is None:
            return None
        user = DirectoryUser.model_validate(raw["user"])
        if user.tenant_id != tenant_id or not user.is_active:
            raise ValueError()
        return user
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None


async def profile(tenant_id: UUID, subject: str) -> UserResponse:
    user = await find_profile(tenant_id, subject)
    if user is None:
        raise HTTPException(404, "Active tenant profile unavailable", headers=NO_STORE)
    return user


async def active_profiles(tenants: list[UUID], subject: str) -> set[UUID]:
    if not tenants:
        return set()
    if len(tenants) > 128 or len(set(tenants)) != len(tenants):
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE)
    query = dict(tenant_ids=list(map(str, tenants)), subject=subject)
    raw = await plane_post(
        query, None, operation="tenant-profiles", token_env_var="PLANE_USER_TENANT_DIRECTORY_TOKEN",
        unavailable=UNAVAILABLE, max_bytes=16384,
    )
    if (not isinstance(raw, dict) or set(raw) != {*query, "active"}
            or any(raw[key] != value for key, value in query.items())
            or not isinstance(raw["active"], list) or len(raw["active"]) != len(tenants)
            or any(type(flag) is not bool for flag in raw["active"])):
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE)
    return {tenant for tenant, flag in zip(tenants, raw["active"], strict=True) if flag}
