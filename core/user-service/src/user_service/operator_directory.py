"""Send authorized operator changes once. Plane owns the audit transaction."""
from fastapi import HTTPException

from user_service.plane_read import NO_STORE, plane_post


async def edit(tenant_id, session, user_id, body, *, operation):
    if not session or not session.strip():
        raise HTTPException(403, "Operator session required")
    if not body.reason.strip():
        raise HTTPException(422, "Reason required")
    fields = body.model_dump(mode="json")
    if operation == "membership":
        detail = dict(group=body.group_name, op=body.op)
        missing = "Group not found"
    elif operation == "role":
        detail = dict(role_id=str(body.role_id))
        missing = "Role not found"
    elif operation == "model-preference/clear":
        detail = dict(model_name=None)
        missing = None
    else:
        raise ValueError("Unknown operator edit")
    tenant = str(tenant_id)
    payload = dict(fields, tenant_id=tenant, user_id=str(user_id))
    unavailable = "Operator edit unavailable"
    errors = {403: "Current network administrator required", 404: "User not found"}
    if missing:
        errors[409] = missing
    try:
        data = await plane_post(
            payload, None, operation="operator/" + operation,
            token_env_var="PLANE_USER_OPERATOR_EDIT_TOKEN", unavailable=unavailable,
            errors=errors,
            max_bytes=4096, operator_session=session,
        )
    except HTTPException as exc:
        if missing and exc.status_code == 409:
            raise HTTPException(404, missing, headers=NO_STORE) from None
        raise
    expected = dict(detail, user_id=str(user_id))
    if data != dict(expected, tenant_id=tenant):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return expected


async def require_console_authority(tenant, session, subject):
    if not session or not subject.strip():
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    unavailable = "Current operator directory unavailable"
    data = await plane_post(
        dict(tenant_id=str(tenant)), None, operation="operator/authority",
        token_env_var="PLANE_USER_OPERATOR_DIRECTORY_TOKEN", operator_session=session,
        unavailable=unavailable, max_bytes=8192,
        errors={403: "Current network administrator required"},
    )
    if data != dict(tenant_id=str(tenant), subject=subject):
        raise HTTPException(503, unavailable, headers=NO_STORE)
