"""Private account status via a read-only Plane operation."""
import asyncio
import json
from contextlib import asynccontextmanager
import os

import httpx
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse

from user_service.closure_contracts import Principal, require_reader
from user_service.lifecycle_read import key_blocked


async def plane_status(subject=None):
    origin = os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or ""
    token = os.getenv("PLANE_USER_STATUS_TOKEN", "").strip()
    try:
        url = httpx.URL(origin.strip())
        if (not token or not url.host or url.scheme != "https" or url.userinfo
                or url.query or url.fragment or url.path != "/"):
            raise ValueError()
        endpoint = url.join("/api/v1/hypermesh/internal/user/status")
        async with asyncio.timeout(3), httpx.AsyncClient(
            timeout=3, trust_env=False, follow_redirects=False,
            headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"},
        ) as client:
            method = "GET" if subject is None else "POST"
            target = str(endpoint) + "/ready" if subject is None else endpoint
            payload = None if subject is None else {"subject": subject}
            async with client.stream(method, target, json=payload) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError()
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=1024):
                    if len(data) + len(chunk) > 1024:
                        raise ValueError()
                    data.extend(chunk)
            body = json.loads(data)
            field = "ready" if subject is None else "blocked"
            if (not isinstance(body, dict) or set(body) != {field} or type(body[field]) is not bool
                    or (subject is None and not body[field])):
                raise ValueError()
            return body[field]
    except (TimeoutError, ValueError, httpx.InvalidURL, httpx.HTTPError):
        raise RuntimeError("Account-status reader unavailable") from None


async def check(principal: Principal):
    if principal.subject.startswith("apikey:"):
        return {"blocked": await key_blocked(principal)}
    return {"blocked": not principal.subject.strip() or await plane_status(principal.subject)}


def create_app():
    @asynccontextmanager
    async def lifespan(app):
        if os.environ.get("ACCOUNT_STATUS_READER_ENABLED", "").lower() != "true":
            raise RuntimeError("Account-status reader disabled")
        await plane_status()
        yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_api_route('/api/v1/internal/account-lifecycle/check', check, methods=['POST'],
                     dependencies=[Depends(require_reader)])

    @app.middleware('http')
    async def opaque_errors(request, call_next):
        try:
            response = await call_next(request)
            response.headers['Cache-Control'] = 'no-store'
            return response
        except Exception:
            return JSONResponse(status_code=503, content={'detail': 'Account-status reader unavailable'},
                                headers={'Cache-Control': 'no-store'})

    @app.get('/internal/ready', dependencies=[Depends(require_reader)])
    async def ready():
        await plane_status()
        return {'ready': True}

    return app


app = create_app()
