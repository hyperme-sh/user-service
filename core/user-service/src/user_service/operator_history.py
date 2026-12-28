"""Read a tenant-scoped operator audit page without a local fallback."""
from uuid import UUID

from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictInt, ValidationError

from user_service.plane_read import NO_STORE, plane_post


class Entry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    tenant_id: UUID
    actor: str
    action: str
    target_kind: str
    target_id: str
    reason: str
    created_at: AwareDatetime
    detail: dict[str, str]


class Page(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    limit: StrictInt
    offset: StrictInt
    items: list[Entry]


async def read(tenant, session, limit, offset):
    if not session:
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    unavailable = "Operator audit unavailable"
    data = await plane_post(
        dict(tenant_id=str(tenant), limit=limit, offset=offset), None,
        operation="operator/audit", token_env_var="PLANE_USER_OPERATOR_AUDIT_TOKEN",
        operator_session=session, unavailable=unavailable, max_bytes=4 * 1024 * 1024,
        errors={403: "Current network administrator required"},
    )
    try:
        page = Page.model_validate(data)
    except ValidationError:
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
    if (page.tenant_id != tenant or page.limit != limit or page.offset != offset
            or len(page.items) > limit or any(row.tenant_id != tenant for row in page.items)):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return dict(items=data["items"], limit=limit, offset=offset)
