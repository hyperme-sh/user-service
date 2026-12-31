"""Tenant and member organization reads through Plane."""
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, StrictInt

from user_service.domain.dtos import OrganizationListPage, OrganizationResponse
from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Organization directory unavailable"


class Organization(OrganizationResponse):
    model_config = ConfigDict(extra="forbid")


class SearchPage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    q: str | None
    items: list[Organization]
    total: StrictInt
    offset: StrictInt
    limit: StrictInt


async def detail(tenant_id, organization_id):
    raw = await plane_post(
        dict(tenant_id=str(tenant_id), organization_id=str(organization_id)), None,
        operation="organization-detail", token_env_var="PLANE_USER_ORG_DIRECTORY_TOKEN", unavailable=UNAVAILABLE,
        errors={404: "Organization not found"}, max_bytes=8192,
    )
    try:
        row = Organization.model_validate(raw)
        if row.id != organization_id or row.tenant_id != tenant_id:
            raise ValueError()
        return row
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None


async def search(tenant_id, limit, offset, q):
    raw = await plane_post(
        dict(tenant_id=str(tenant_id), limit=limit, offset=offset, q=q), None,
        operation="organization-search", token_env_var="PLANE_USER_ORG_DIRECTORY_TOKEN", unavailable=UNAVAILABLE,
        max_bytes=4 * 1024 * 1024,
    )
    return _validated_page(raw, tenant_id, limit, offset, q)


async def member_page(tenant_id, subject, *, limit, offset, q=None, require_profile=False):
    raw = await plane_post(
        dict(tenant_id=str(tenant_id), subject=subject, limit=limit, offset=offset, q=q), None,
        operation="member-organizations", token_env_var="PLANE_USER_ORG_DIRECTORY_TOKEN",
        unavailable=UNAVAILABLE, max_bytes=4 * 1024 * 1024,
    )
    if (not isinstance(raw, dict) or raw.get("subject") != subject
            or type(raw.get("profile_active")) is not bool):
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE)
    fields = {k: v for k, v in raw.items() if k not in ("subject", "profile_active")}
    page = _validated_page(fields, tenant_id, limit, offset, q)
    if not raw["profile_active"]:
        if page.total:
            raise HTTPException(503, UNAVAILABLE, headers=NO_STORE)
        if require_profile:
            raise HTTPException(403, "Current tenant membership required", headers=NO_STORE)
    return page


async def operator_search(tenant_id, session, q):
    if not session:
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    raw = await plane_post(
        dict(tenant_id=str(tenant_id), limit=100, offset=0, q=q), None,
        operation="operator/organizations", token_env_var="PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
        operator_session=session, unavailable=UNAVAILABLE, max_bytes=4 * 1024 * 1024,
        errors={403: "Current network administrator required"},
    )
    return _validated_page(raw, tenant_id, 100, 0, q)


def _validated_page(raw, tenant_id, limit, offset, q):
    try:
        page = SearchPage.model_validate(raw)
        if (page.tenant_id != str(tenant_id) or page.q != q
                or page.limit != limit or page.offset != offset or page.total < 0
                or len(page.items) != min(limit, max(0, page.total - offset))
                or any(row.tenant_id != tenant_id for row in page.items)
                or len({row.id for row in page.items}) != len(page.items)):
            raise ValueError()
        return OrganizationListPage(items=page.items, total=page.total, limit=limit, offset=offset)
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None
