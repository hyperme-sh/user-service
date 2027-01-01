"""Validate Plane membership replies against the authorized subject and scope."""
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool

from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Organization membership unavailable"
READ = "PLANE_USER_ORG_DIRECTORY_TOKEN"
WRITE = "PLANE_USER_MEMBERSHIP_WRITE_TOKEN"


class Member(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: UUID
    role: Literal["admin", "member"]
    can_purchase_leases: StrictBool


class ListedMember(Member):
    enabled: StrictBool


def unavailable():
    return HTTPException(503, UNAVAILABLE, headers=NO_STORE)


async def exchange(operation, query, field, *, write=False):
    reply = await plane_post(
        query, None, operation=operation, token_env_var=WRITE if write else READ,
        unavailable=UNAVAILABLE, max_bytes=4 * 1024 * 1024 if field == "items" else 8192,
        errors={403: "Current organization authority required", 404: "Organization or identity unavailable"},
    )
    if (not isinstance(reply, dict) or set(reply) != {*query, field}
            or any(type(reply[key]) is not type(value) or reply[key] != value for key, value in query.items())):
        raise unavailable()
    return reply[field]


def scope(tenant, organization, subject):
    return dict(tenant_id=str(tenant), organization_id=str(organization) if organization else None, subject=subject)


async def member(tenant, organization, subject):
    row = await exchange("organization-member", scope(tenant, organization, subject), "member")
    try:
        return Member.model_validate(row).model_dump() if row is not None else None
    except ValueError:
        raise unavailable() from None


async def purchases(tenant, subject, organization=None):
    query = dict(scope(tenant, organization, subject), purchase_only=True)
    ids = await exchange("organization-member", query, "organizations")
    if not isinstance(ids, list) or len(ids) > 2 or not all(isinstance(item, str) for item in ids):
        raise unavailable()
    try:
        rows = [UUID(item) for item in ids]
    except ValueError:
        raise unavailable() from None
    if len(set(rows)) != len(rows) or (organization and any(str(row) != str(organization) for row in rows)):
        raise unavailable()
    return rows


async def members(tenant, organization, subject):
    items = await exchange("organization-members", scope(tenant, organization, subject), "items")
    if not isinstance(items, list):
        raise unavailable()
    try:
        rows = [ListedMember.model_validate(row).model_dump() for row in items]
    except ValueError:
        raise unavailable() from None
    if len({row["user_id"] for row in rows}) != len(rows):
        raise unavailable()
    return rows


async def change(tenant, organization, subject, user, body=None):
    query = dict(scope(tenant, organization, subject), user_id=str(user),
                 operation="set" if body else "revoke", role=body.role if body else "member",
                 can_purchase_leases=body.can_purchase_leases if body else False)
    enabled = await exchange("organization-membership/change", query, "enabled", write=True)
    if enabled is not (body is not None):
        raise unavailable()
