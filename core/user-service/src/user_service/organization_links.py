"""Plane organization mutations and provider lookups after User authorization."""
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from user_service.domain.dtos import OrganizationIdpLinkList, OrganizationIdpLinkResponse
from user_service.organization_directory import Organization
from user_service.plane_read import NO_STORE, plane_post

UNAVAILABLE = "Organization operation unavailable"
MISSING = "Organization not found"
DUPLICATE = "That identity-provider organization is already linked"


class Link(OrganizationIdpLinkResponse):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["google", "microsoft", "github"]
    external_key: str = Field(min_length=1, max_length=256)


class Links(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    organization_id: str
    items: list[Link]


async def request(operation, query, errors):
    if operation == "create":
        name = "PLANE_USER_ORG_CREATE_TOKEN"
    elif operation in ("idp/list", "idp/match"):
        name = "PLANE_USER_IDP_READ_TOKEN"
    else:
        name = "PLANE_USER_IDP_WRITE_TOKEN"
    return await plane_post(
        query, None, operation="organization-" + operation, token_env_var=name,
        unavailable=UNAVAILABLE, errors=errors, max_bytes=8 * 1024 * 1024 if operation == "idp/list" else 8192,
    )


def unavailable():
    return HTTPException(503, UNAVAILABLE, headers=NO_STORE)


async def create(tenant_id, legal_name):
    query = dict(tenant_id=str(tenant_id), legal_name=legal_name)
    raw = await request("create", query, {409: "Organization already exists"})
    try:
        org = Organization.model_validate(raw)
        if not org.id.int or org.tenant_id != tenant_id or org.legal_name != legal_name:
            raise ValueError()
        return org
    except ValueError:
        raise unavailable() from None


def checked_link(raw, fields):
    try:
        link = Link.model_validate(raw)
        values = link.model_dump(mode="json")
        if not link.id.int or not link.organization_id.int or any(values[k] != v for k, v in fields.items()):
            raise ValueError()
        return link
    except ValueError:
        raise unavailable() from None


async def match(tenant_id, provider, key):
    query = dict(tenant_id=str(tenant_id), provider=provider, external_key=key)
    raw = await request("idp/match", query, {404: "No enterprise link for this sign-in"})
    return checked_link(raw, query)


async def link(tenant_id, organization_id, provider, key, subject):
    fields = dict(tenant_id=str(tenant_id), organization_id=str(organization_id), provider=provider, external_key=key)
    raw = await request("idp/link", dict(fields, linked_by_sub=subject), {404: MISSING, 409: DUPLICATE})
    return checked_link(raw, fields)


async def list_links(tenant_id, organization_id):
    query = dict(tenant_id=str(tenant_id), organization_id=str(organization_id))
    raw = await request("idp/list", query, {404: MISSING})
    try:
        page = Links.model_validate(raw)
        if (page.tenant_id != str(tenant_id) or page.organization_id != str(organization_id)
                or len({row.id for row in page.items}) != len(page.items)
                or len({(row.provider, row.external_key) for row in page.items}) != len(page.items)):
            raise ValueError()
        return OrganizationIdpLinkList(items=[checked_link(row, query) for row in page.items])
    except ValueError:
        raise unavailable() from None


async def unlink(tenant_id, organization_id, link_id):
    query = dict(tenant_id=str(tenant_id), organization_id=str(organization_id), link_id=str(link_id))
    if await request("idp/unlink", query, {404: "Link not found"}) != query:
        raise unavailable()
