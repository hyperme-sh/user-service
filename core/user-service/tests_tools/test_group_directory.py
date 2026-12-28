import json
from uuid import uuid4

from fastapi import HTTPException
import httpx
import pytest

from user_service.group_directory import group_detail, group_members, search_groups, user_groups


@pytest.mark.asyncio
async def test_directory_scope_pagination_and_failure(monkeypatch):
    tenant, user, group = uuid4(), uuid4(), uuid4()
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_GROUP_DIRECTORY_TOKEN", "directory")
    replies = []
    calls = []

    def handle(request):
        assert request.headers["Authorization"] == "Bearer directory"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert request.method == "POST"
        calls.append((request.url.path, json.loads(request.content)))
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    scope = dict(tenant_id=str(tenant), group_id=str(group), limit=1, offset=2)
    row = dict(user_id=str(user), email="member@example.org", first_name="A", last_name="B",
               group_id=str(group), group_name="team", is_active=False, role_id=None)
    roster = dict(scope, total=3, items=[row])
    replies.append(httpx.Response(200, json=roster))
    result = await group_members(tenant, group, 1, 2)
    assert result.total == 3 and result.items[0].is_active is False
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/group-members", scope)
    for changes in [dict(tenant_id=str(uuid4())), dict(offset=0), dict(items=[]),
                    dict(items=[dict(row, group_id=str(uuid4()))]), dict(items=[dict(row, is_active=1)])]:
        replies.append(httpx.Response(200, json={**roster, **changes}))
        with pytest.raises(HTTPException) as exc:
            await group_members(tenant, group, 1, 2)
        assert exc.value.status_code == 503

    target = dict(tenant_id=str(tenant), user_id=str(user))
    item = dict(id=str(group), tenant_id=str(tenant), role_id=str(uuid4()), name="team", description="x"*2048)
    replies.append(httpx.Response(200, json=dict(target, items=[item])))
    assert (await user_groups(tenant, user)).items[0].id == group
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/user-groups", target)
    for reply, status in [(httpx.Response(404), 404), (httpx.Response(403), 503),
                          (httpx.Response(200, json=dict(target, items=[item, item])), 503),
                          (httpx.Response(200, json=dict(target, items=[dict(item, tenant_id=str(uuid4()))])), 503)]:
        replies.append(reply)
        with pytest.raises(HTTPException) as exc:
            await user_groups(tenant, user)
        assert exc.value.status_code == status

    replies.append(httpx.Response(200, json=item))
    assert (await group_detail(tenant, group)).id == group
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/group-detail",
                         dict(tenant_id=str(tenant), group_id=str(group)))
    for response, status in [(httpx.Response(404), 404),
                             (httpx.Response(200, json=dict(item, id=str(uuid4()))), 503),
                             (httpx.Response(200, json=dict(item, tenant_id=str(uuid4()))), 503)]:
        replies.append(response)
        with pytest.raises(HTTPException) as exc:
            await group_detail(tenant, group)
        assert exc.value.status_code == status

    query = dict(tenant_id=str(tenant), limit=2, offset=1, q=" Team ")
    page = dict(query, total=2, items=[item])
    replies.append(httpx.Response(200, json=page))
    assert (await search_groups(tenant, 2, 1, " Team ")).items[0].id == group
    assert calls[-1] == ("/api/v1/hypermesh/internal/user/group-search", query)
    for changes in [dict(q="other"), dict(total=-1), dict(offset=0), dict(items=[]),
                    dict(items=[item, item], total=3), dict(items=[dict(item, tenant_id=str(uuid4()))])]:
        replies.append(httpx.Response(200, json={**page, **changes}))
        with pytest.raises(HTTPException) as exc:
            await search_groups(tenant, 2, 1, " Team ")
        assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_create_group_validates_write_result(monkeypatch):
    from user_service.domain.dtos import GroupCreateBody
    from user_service.group_directory import create_group

    tenant, role, group = uuid4(), uuid4(), uuid4()
    body = GroupCreateBody(role_id=role, name="Team", description="x" * 2000)
    fields = dict(body.model_dump(mode="json"), tenant_id=str(tenant))
    result = dict(fields, id=str(group))
    replies = []
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.invalid")
    monkeypatch.setenv("PLANE_USER_GROUP_CREATE_TOKEN", "creator")

    def handle(request):
        assert request.url.path == "/api/v1/hypermesh/internal/user/group-create"
        assert request.headers["Authorization"] == "Bearer creator"
        assert request.headers["X-Tenant-ID"] == str(tenant)
        assert json.loads(request.content) == fields
        return replies.pop(0)

    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handle), **kw))
    replies.append(httpx.Response(200, json=result))
    assert (await create_group(tenant, body)).id == group
    for changes in [dict(tenant_id=str(uuid4())), dict(role_id=str(uuid4())), dict(name="other"),
                    dict(id="invalid"), dict(description=None), dict(extra=True)]:
        replies.append(httpx.Response(200, json={**result, **changes}))
        with pytest.raises(HTTPException) as exc:
            await create_group(tenant, body)
        assert exc.value.status_code == 503
    for status, expected in [(404, 404), (409, 409), (403, 503)]:
        replies.append(httpx.Response(status))
        with pytest.raises(HTTPException) as exc:
            await create_group(tenant, body)
        assert exc.value.status_code == expected
    assert not replies
