"""Scope private Plane directory projections to the authorized User request."""
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt

from user_service.domain.dtos import GroupListPage, GroupMemberListPage, GroupMemberResponse, GroupResponse
from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Group directory unavailable"


class Member(GroupMemberResponse):
    model_config = ConfigDict(extra="forbid")
    is_active: StrictBool


class Group(GroupResponse):
    model_config = ConfigDict(extra="forbid")


class Roster(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    group_id: str
    items: list[Member]
    total: StrictInt
    offset: StrictInt
    limit: StrictInt


class Assignments(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    user_id: str
    items: list[Group]


async def directory(operation, query, missing):
    return await plane_post(
        query, None, operation=operation, token_env_var="PLANE_USER_GROUP_DIRECTORY_TOKEN",
        unavailable=UNAVAILABLE, errors={404: missing}, max_bytes=8 * 1024 * 1024,
    )


async def group_members(tenant_id, group_id, limit, offset):
    query = dict(tenant_id=str(tenant_id), group_id=str(group_id), limit=limit, offset=offset)
    raw = await directory("group-members", query, "Group not found")
    try:
        page = Roster.model_validate(raw)
        if (page.tenant_id != str(tenant_id) or page.group_id != str(group_id)
                or page.limit != limit or page.offset != offset
                or len(page.items) != min(limit, max(0, page.total - offset))
                or any(item.group_id != group_id for item in page.items)
                or len({item.user_id for item in page.items}) != len(page.items)):
            raise ValueError()
        return GroupMemberListPage(items=page.items, total=page.total, offset=offset, limit=limit)
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None


async def user_groups(tenant_id, user_id):
    raw = await directory("user-groups", dict(tenant_id=str(tenant_id), user_id=str(user_id)), "User not found")
    try:
        page = Assignments.model_validate(raw)
        if (page.tenant_id != str(tenant_id) or page.user_id != str(user_id)
                or any(item.tenant_id != tenant_id for item in page.items)
                or len({item.id for item in page.items}) != len(page.items)):
            raise ValueError()
        count = len(page.items)
        return GroupListPage(items=page.items, total=count, limit=count or 1, offset=0)
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None
