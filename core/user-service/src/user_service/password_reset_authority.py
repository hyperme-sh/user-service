"""Private, purpose-bound password-action authority; never mount in the public app."""
from contextlib import asynccontextmanager
import asyncio
import hmac
import os
import json
import uuid

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from user_service.interfaces.api.operator_routes import require_support, _tenant
from user_service.password_reset import (
    KeycloakPasswordResetClient, PasswordResetTargetMismatch, PasswordResetUnavailable,
    operations_secret, tls_context,
)


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    email: str = Field(min_length=3, max_length=512)


def plane_client(token):
    return httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False,
                             headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"})


async def lookup(body=None):
    token = os.getenv("PLANE_USER_RESET_TOKEN", "").strip()
    origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or ""
    try:
        url = httpx.URL(origin.strip())
        if (not token or token in (operations_secret(), os.getenv("PASSWORD_RESET_KEYCLOAK_CLIENT_SECRET"))
                or not url.host or url.scheme != "https"
                or url.userinfo or url.query or url.fragment or url.path != "/"):
            raise ValueError()
        target = url.join("/api/v1/hypermesh/internal/user/reset-target" + ("/ready" if body is None else ""))
        payload = None if body is None else body.model_dump(mode="json")
        async with asyncio.timeout(3), plane_client(token) as client:
            async with client.stream("GET" if body is None else "POST", target, json=payload) as response:
                if body is not None and response.status_code == 409:
                    return None
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=1024):
                    if len(data) + len(chunk) > 8192:
                        raise ValueError()
                    data.extend(chunk)
        row = json.loads(data)
        if body is None:
            if not isinstance(row, dict) or row.get("ready") is not True:
                raise ValueError()
            return None
        if (not isinstance(row, dict) or set(row) != {"tenant_id", "user_id", "email", "subject"}
                or row["tenant_id"] != str(body.tenant_id) or row["user_id"] != str(body.user_id)
                or not isinstance(row["subject"], str) or not row["subject"].strip()
                or not isinstance(row["email"], str) or not row["email"].strip()
                or row["email"].strip().casefold() != body.email.strip().casefold()):
            raise ValueError()
        return row
    except (TimeoutError, ValueError, httpx.HTTPError, httpx.InvalidURL):
        raise PasswordResetUnavailable() from None


def create_app():
    @asynccontextmanager
    async def lifespan(app):
        try:
            operations_secret()
            await lookup()
            async with httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False,
                                         verify=tls_context("PASSWORD_RESET_KEYCLOAK_CA")) as client:
                app.state.identity = KeycloakPasswordResetClient(client)
                yield
        except Exception:
            raise PasswordResetUnavailable() from None

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        response = None
        try:
            if request.url.path != "/internal/password-reset" or request.method != "POST":
                response = JSONResponse(status_code=404, content={"detail": "Not found"})
            elif not hmac.compare_digest(request.headers.get("X-Password-Reset-Token", "").encode(),
                                         operations_secret().encode()):
                response = JSONResponse(status_code=403, content={"detail": "Password reset authority required"})
            else:
                async with asyncio.timeout(10):
                    try:
                        claims = await asyncio.to_thread(require_support, request)
                    except HTTPException as error:
                        return JSONResponse(status_code=error.status_code,
                                            content={"detail": "Operator authority required"},
                                            headers={"Cache-Control": "no-store"})
                    request.state.reset_tenant = _tenant(claims)
                    response = await call_next(request)
        except Exception:
            response = JSONResponse(status_code=503, content={"detail": "Password reset unavailable"})
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/internal/password-reset")
    async def reset(request: Request, body: ResetRequest):
        if request.state.reset_tenant != body.tenant_id:
            return JSONResponse(status_code=403, content={"detail": "Operator tenant mismatch"})
        target = await lookup(body)
        if target is None:
            return JSONResponse(status_code=409, content={"detail": "Password reset identity mismatch"})
        try:
            await app.state.identity.send(subject=target["subject"], email=target["email"])
        except PasswordResetTargetMismatch:
            return JSONResponse(status_code=409, content={"detail": "Password reset identity mismatch"})
        return {"sent": True}

    return app
