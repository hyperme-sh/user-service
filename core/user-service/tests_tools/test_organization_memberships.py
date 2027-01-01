from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from user_service import organization_memberships as api


@pytest.mark.asyncio
async def test_grant_reply_scope_and_permissions(monkeypatch):
    tenant, org, user = uuid4(), uuid4(), uuid4()
    query = dict(tenant_id=str(tenant), organization_id=str(org), subject="person")
    member = dict(user_id=str(user), role="member", can_purchase_leases=False)
    post = AsyncMock(return_value=dict(query, member=member))
    monkeypatch.setattr(api, "plane_post", post)
    assert (await api.member(tenant, org, "person"))["user_id"] == user
    for invalid in (dict(query, member=member, subject="other"), dict(query, member=member, organization_id=str(uuid4())),
                    dict(query, member=dict(member, can_purchase_leases=1)), dict(query, member=dict(member, role="root"))):
        post.return_value = invalid
        with pytest.raises(HTTPException) as error:
            await api.member(tenant, org, "person")
        assert error.value.status_code == 503
    post.return_value = dict(query, purchase_only=True, organizations=[str(uuid4())])
    with pytest.raises(HTTPException) as error:
        await api.purchases(tenant, "person", org)
    assert error.value.status_code == 503
    post.return_value = dict(query, operation="revoke", user_id=str(user), role="member",
                             can_purchase_leases=False, enabled=True)
    with pytest.raises(HTTPException) as error:
        await api.change(tenant, org, "person", user)
    assert error.value.status_code == 503
