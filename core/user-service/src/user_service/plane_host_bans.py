"""Host-authority ban predicate for the database-free User process."""
import asyncio
from datetime import UTC, datetime
import json
import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
import httpx

from user_service.host_facts import Facts, Query, authenticate
from user_service.scope_api import legacy_scope_guard

router = APIRouter(dependencies=[Depends(legacy_scope_guard), Depends(authenticate)])
NO_STORE = {"Cache-Control": "no-store"}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError()
    return fields


async def predicate(query, caller):
    origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or ""
    token = os.getenv("PLANE_USER_BANS_TOKEN", "").strip()
    try:
        url = httpx.URL(origin.strip())
        if (not token or caller == "Bearer " + token or url.scheme != "https"
                or not url.host or url.userinfo or url.query or url.fragment or url.path != "/"):
            raise ValueError()
        headers = {"Authorization": "Bearer " + token, "X-Tenant-ID": query["tenant_id"],
                   "Accept-Encoding": "identity"}
        async with asyncio.timeout(3), httpx.AsyncClient(
            trust_env=False, follow_redirects=False, timeout=3
        ) as client:
            async with client.stream("POST", url.join("/api/v1/hypermesh/internal/user/active-ban"),
                                     headers=headers, json=query) as reply:
                if reply.status_code != 200 or reply.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                raw = bytearray()
                async for chunk in reply.aiter_bytes(chunk_size=1024):
                    if len(raw) + len(chunk) > 1024:
                        raise ValueError()
                    raw.extend(chunk)
        result = json.loads(raw, object_pairs_hook=unique_fields)
        if (not isinstance(result, dict) or set(result) != {"tenant_id", "request_id", "banned"}
                or result["tenant_id"] != query["tenant_id"] or result["request_id"] != query["request_id"]
                or type(result["banned"]) is not bool):
            raise ValueError()
        return result["banned"]
    except (ValueError, TimeoutError, httpx.InvalidURL, httpx.HTTPError, RecursionError):
        raise HTTPException(503, "Host ban status unavailable", headers=NO_STORE) from None


@router.post("/internal/host-authority", response_model=Facts)
async def lookup(body: Query, request: Request, response: Response):
    if body.operation != "bans":
        raise HTTPException(503, "User Plane operations unavailable", headers=NO_STORE)
    if request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]:
        raise HTTPException(403, "Tenant mismatch", headers=NO_STORE)
    query = body.model_dump(mode="json", include={"tenant_id", "request_id", "users", "groups", "devices"})
    banned = await predicate(query, request.headers["authorization"])
    response.headers.update(NO_STORE)
    return Facts(request_id=body.request_id, tenant_id=body.tenant_id, operation="bans",
                 observed_at=datetime.now(UTC), banned=banned)
