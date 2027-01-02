"""Opt-in User runtime during the Plane migration."""
import os

from fastapi import FastAPI
from fastapi.responses import JSONResponse


def create_app():
    if any(os.getenv(key) for key in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_URL_SECRET_FILE")):
        raise ValueError("Staged Plane mode cannot use a database connection")
    # Staged startup skips user_service.app, which normally loads the identity settings.
    from controlplane_api.config import settings
    from controlplane_identity.configuration import configure_identity

    configure_identity(settings)
    app = FastAPI(title="User", docs_url=None, redoc_url=None, openapi_url=None)

    from controlplane_api.version import router as version_router

    from user_service.closure_proxy import read_router, router as closure_router
    from user_service.acl_membership import router as membership_router
    from user_service.plane_host_bans import router as bans_router
    from user_service.plane_host_setup import router as host_setup_router
    from user_service.plane_operator_bans import router as operator_bans_router
    from user_service.plane_startup_context import router as context_router
    from user_service.plane_startup_owner import router as startup_router

    app.include_router(version_router)
    from user_service.plane_wallet import router as wallet_router
    app.include_router(wallet_router, prefix="/api/v1")
    app.include_router(closure_router, prefix="/api/v1")
    app.include_router(read_router, prefix="/api/v1")
    app.include_router(context_router, prefix="/api/v1")
    app.include_router(startup_router, prefix="/api/v1/internal")
    app.include_router(host_setup_router, prefix="/api/v1/internal")
    app.include_router(membership_router, prefix="/api/v1")
    app.include_router(bans_router, prefix="/api/v1")
    app.include_router(operator_bans_router, prefix="/api/v1")

    @app.get("/api/v1/health/")
    def live():
        return {"status": "alive", "ready": False, "mode": "staged"}

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def unavailable():
        return JSONResponse(
            {"detail": "User Plane operations unavailable", "ready": False},
            status_code=503,
            headers={"Cache-Control": "no-store"},
        )

    return app
