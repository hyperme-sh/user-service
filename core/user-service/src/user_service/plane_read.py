"""Bounded, authenticated Plane POST requests for User operations."""
import asyncio
import json
import logging
import os

from fastapi import HTTPException
import httpx

logger = logging.getLogger(__name__)
NO_STORE = {"Cache-Control": "no-store"}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError()
    return fields


def plane_url(operation, token_env_var, test_registration):
    primary = os.getenv("HYPERMESH_PLANE_URL")
    setting = "HYPERMESH_PLANE_URL" if primary else "PLANE_SERVICE_URL"
    origin = primary or os.getenv("PLANE_SERVICE_URL", "")
    if not origin.strip():
        logger.error("Missing Plane origin in HYPERMESH_PLANE_URL or PLANE_SERVICE_URL")
        raise ValueError()
    try:
        url = httpx.URL(origin.strip())
        private_host_bans = (test_registration and operation == "active-ban"
                             and token_env_var == "PLANE_USER_BANS_TOKEN"
                             and origin == "http://plane:8000")
        if ((url.scheme != "https" and not private_host_bans)
                or not url.host or url.userinfo or url.query or url.fragment or url.path != "/"):
            raise ValueError()
    except (ValueError, httpx.InvalidURL):
        logger.error("Invalid Plane origin in %s", setting)
        raise
    return url


def plane_credential(token_env_var, unavailable):
    token = os.getenv(token_env_var, "").strip()
    if not token:
        logger.error("Missing Plane credential in %s", token_env_var)
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return token


async def _read_json(reply, max_bytes):
    if reply.headers.get("content-encoding", "identity") != "identity":
        raise ValueError()
    raw = bytearray()
    async for chunk in reply.aiter_bytes(chunk_size=1024):
        if len(raw) + len(chunk) > max_bytes:
            raise ValueError()
        raw.extend(chunk)
    return json.loads(raw, object_pairs_hook=unique_fields)


async def _check_profile_denial(reply, token_env_var):
    """Only a confirmed tenant denial can mean no session membership."""
    error = await _read_json(reply, 1024)
    if error == {"detail": "Directory tenant unavailable"}:
        return
    if error == {"detail": "Service credential required"}:
        logger.error("Plane rejected the service credential configured by %s", token_env_var)
    raise ValueError()


async def plane_post(query, caller, *, operation, token_env_var, unavailable, errors=None, test_registration=False, max_bytes=1024, operator_session=None):
    token = plane_credential(token_env_var, unavailable)
    try:
        url = plane_url(operation, token_env_var, test_registration)
    except (ValueError, httpx.InvalidURL):
        if operation in ("wallet-binding", "wallet-binding/bind"):
            unavailable = "Missing or invalid HYPERMESH_PLANE_URL or PLANE_SERVICE_URL"
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
    try:
        if caller == "Bearer " + token:
            raise ValueError()
        headers = {"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}
        if operation == "tenant-profiles":
            headers["X-Tenant-IDs"] = ",".join(query["tenant_ids"])
        elif operation not in ("wallet-binding", "wallet-binding/bind"):
            headers["X-Tenant-ID"] = query["tenant_id"]
        if operator_session is not None:
            allowed = {
                "operator/model-preference/clear": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/soft-delete": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/suspend": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/role": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/membership": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/audit": "PLANE_USER_OPERATOR_AUDIT_TOKEN",
                "operator/users": "PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
                "operator/organizations": "PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
                "operator/reset-recipient": "PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
                "operator/reset-mail-audit": "PLANE_USER_OPERATOR_EDIT_TOKEN",
                "operator/authority": "PLANE_USER_OPERATOR_DIRECTORY_TOKEN",
                "operator/peers/list": "PLANE_USER_PEER_READ_TOKEN",
                "operator/peers/save": "PLANE_USER_PEER_WRITE_TOKEN",
                "bans/history": "PLANE_USER_BAN_HISTORY_TOKEN",
            }
            if (operation not in allowed or allowed[operation] != token_env_var
                    or not operator_session or operator_session == token):
                raise ValueError()
            headers["X-Operator-Session"] = operator_session
        async with asyncio.timeout(3), httpx.AsyncClient(
            trust_env=False, follow_redirects=False, timeout=3
        ) as client:
            async with client.stream("POST", url.join("/api/v1/hypermesh/internal/user/" + operation),
                                     headers=headers, json=query) as reply:
                if operation == "tenant-profile" and reply.status_code == 403:
                    await _check_profile_denial(reply, token_env_var)
                if errors and reply.status_code in errors:
                    raise HTTPException(reply.status_code, errors[reply.status_code], headers=NO_STORE)
                if reply.status_code != 200:
                    raise ValueError()
                return await _read_json(reply, max_bytes)
    except (ValueError, TimeoutError, httpx.InvalidURL, httpx.HTTPError, RecursionError):
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
