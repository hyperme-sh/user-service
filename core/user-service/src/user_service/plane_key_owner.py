"""Production key policy over current Plane directory facts."""
from datetime import UTC, datetime
import os
import re

from controlplane_identity.startup import TEST_ISSUER
from fastapi import HTTPException
from fastapi.responses import JSONResponse

from user_service import key_facts, network_key_policy as policy
from user_service.plane_read import NO_STORE, plane_post


def production():
    return "API_KEYS_AUTHORITY_GENERATION" in os.environ


def authenticate(request):
    issuer = os.getenv("KEYCLOAK_ISSUER", "")
    if (not issuer.startswith("https://") or issuer == TEST_ISSUER
            or not re.fullmatch(r"production-v[1-9][0-9]{0,115}", os.getenv("API_KEYS_AUTHORITY_GENERATION", ""))
            or not re.fullmatch("[a-f0-9]{64}", os.getenv("API_KEYS_AUTHORITY_MANIFEST_SHA256", ""))):
        raise HTTPException(503, "Production authority unavailable", headers=NO_STORE)
    if len(request.headers.getlist("authorization")) != 1:
        raise HTTPException(401, "Unique authority credential required", headers=NO_STORE)
    key_facts.authenticate(request)


def allowed(body, facts):
    if body.scope_kind == "organization":
        if body.scopes:
            return False
        if body.operation == "read" or (body.operation == "manage" and body.purpose == "renter"):
            return facts["readable"]
        return facts["purchase"] if body.purpose == "renter" else facts["admin"]
    if not facts["admin"]:
        return False
    if (body.deployment_operation == policy.S3RCH_SITE_OPERATION
            or (policy.S3RCH_SITE_SCOPES - {"oracles:attest"}).intersection(body.scopes)):
        return policy.s3rch_site_key_allowed(body.tenant_id, body.network_id, body.purpose,
                                            body.scopes, body.operation, body.deployment_operation)
    if body.deployment_operation:
        return policy.deployment_service_key_allowed(body.network_id, body.purpose, body.scopes,
                                                     body.deployment_operation)
    return body.operation == "read" or policy.network_service_key_allowed(
        body.network_id, body.purpose, body.scopes)


async def lookup(body, request):
    authenticate(request)
    if (request.headers.getlist("x-tenant-id") != [str(body.tenant_id)]
            or body.generation != os.environ["API_KEYS_AUTHORITY_GENERATION"]
            or body.manifest_sha256 != os.environ["API_KEYS_AUTHORITY_MANIFEST_SHA256"]):
        raise HTTPException(403, "Current tenant and manifest required", headers=NO_STORE)
    query = body.model_dump(mode="json", include={
        "tenant_id", "organization_id", "network_id", "subject", "request_id"})
    unavailable = "Current owner unavailable"
    facts = await plane_post(query, request.headers["authorization"], operation="key-owner",
                             token_env_var="PLANE_USER_ORG_DIRECTORY_TOKEN", max_bytes=8192,
                             unavailable=unavailable, errors={403: "Inactive owner"})
    flags = {"admin", "readable", "purchase"}
    if (not isinstance(facts, dict) or set(facts) != set(query) | flags
            or any(facts[k] != v for k, v in query.items())
            or any(type(facts[k]) is not bool for k in flags)):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    result = body.model_dump(mode="json", exclude={"deployment_operation"} if not body.deployment_operation else None)
    result.update(allowed=allowed(body, facts), org_admin=facts["admin"] and body.scope_kind == "organization",
                  observed_at=datetime.now(UTC).isoformat())
    return JSONResponse(result, headers=NO_STORE)
