"""Read durable peers and submit one audited save to Plane."""
import asyncio
from uuid import UUID

from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool

from api.domain.operator.peers import PeerRecord
from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Operator peers unavailable"


class Peer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    tenant_id: UUID
    display_name: str
    base_url: str
    peer_tenant_id: str
    last_health_ok: StrictBool
    last_health_detail: str
    checked_at: AwareDatetime

    def public(self):
        return PeerRecord(**self.model_dump()).public()


class Page(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID
    items: list[Peer] = Field(max_length=100)
    more: StrictBool


async def _post(query, session, operation, credential):
    if not session:
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    return await plane_post(
        query, None, operation=operation, token_env_var=credential, operator_session=session,
        unavailable=UNAVAILABLE, max_bytes=2 * 1024 * 1024,
        errors={403: "Current network administrator required"},
    )


async def save(tenant, session, body, ok, detail):
    query = dict(tenant_id=str(tenant), display_name=body.display_name.strip(), base_url=body.base_url.strip(),
                 peer_tenant_id=body.peer_tenant_id.strip(), last_health_ok=ok, last_health_detail=detail[:500])
    raw = await _post(query, session, "operator/peers/save", "PLANE_USER_PEER_WRITE_TOKEN")
    try:
        row = Peer.model_validate(raw)
        if row.model_dump(mode="json", exclude={"id", "checked_at"}) != query:
            raise ValueError()
        return row.public()
    except ValueError:
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None


async def _pages(tenant, session):
    query = dict(tenant_id=str(tenant))
    previous = None
    seen = set()
    items = []
    while True:
        raw = await _post(query, session, "operator/peers/list", "PLANE_USER_PEER_READ_TOKEN")
        page = Page.model_validate(raw)
        if page.tenant_id != tenant or (page.more and len(page.items) != 100):
            raise ValueError()
        for row in page.items:
            position = (row.checked_at, row.id)
            if row.tenant_id != tenant or row.id in seen or (previous and position <= previous):
                raise ValueError()
            seen.add(row.id)
            previous = position
            items.append(row.public())
        if not page.more:
            return items
        cursor = page.items[-1].model_dump(mode="json", include={"checked_at", "id"})
        query = dict(query, after=cursor)


async def listing(tenant, session):
    try:
        async with asyncio.timeout(15):
            return {"items": await _pages(tenant, session)}
    except (ValueError, TimeoutError):
        raise HTTPException(503, UNAVAILABLE, headers=NO_STORE) from None
