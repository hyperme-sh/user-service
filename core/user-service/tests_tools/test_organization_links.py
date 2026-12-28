from uuid import uuid4

import pytest
from fastapi import HTTPException

from user_service import organization_links as api


@pytest.mark.asyncio
async def test_reject_mismatched_organization_and_provider_replies(monkeypatch):
    tenant, org, link = uuid4(), uuid4(), uuid4()
    scope = dict(tenant_id=str(tenant), organization_id=str(org))
    row = dict(scope, provider="github", external_key="team", id=str(link))
    replies = []

    async def post(*args, **kwargs):
        return replies.pop(0)

    monkeypatch.setattr(api, "plane_post", post)

    async def reject(call, response):
        replies.append(response)
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 503
        assert exc.value.headers["Cache-Control"] == "no-store"

    await reject(api.create(tenant, "Acme"), dict(id=str(org), tenant_id=str(uuid4()), legal_name="Acme"))
    await reject(api.link(tenant, org, "github", "team", "actor"), dict(row, organization_id=str(uuid4())))
    await reject(api.match(tenant, "github", "team"), dict(row, external_key="other"))
    await reject(api.match(tenant, "github", "team"), dict(row, linked_by_sub="actor"))
    await reject(api.list_links(tenant, org), dict(scope, items=[row, row]))
    await reject(api.list_links(tenant, org), dict(scope, items=[dict(row, tenant_id=str(uuid4()))]))
    await reject(api.unlink(tenant, org, link), dict(scope, link_id=str(uuid4())))
