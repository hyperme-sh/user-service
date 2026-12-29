"""Send authorized operator changes once. Plane owns the audit transaction."""
from datetime import datetime

from fastapi import HTTPException

from user_service.plane_read import NO_STORE, plane_credential, plane_post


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


async def reset_recipient(tenant, session, body):
    if not session or not session.strip():
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    if not body.reason.strip():
        raise HTTPException(422, "Reason required", headers=NO_STORE)
    target = dict(tenant_id=str(tenant), user_id=str(body.user_id))
    unavailable = "Password reset directory unavailable"
    # Fail before contacting the provider if the audit credential cannot be used.
    audit_token = plane_credential("PLANE_USER_OPERATOR_EDIT_TOKEN", unavailable)
    if audit_token in (session, plane_credential("PLANE_USER_OPERATOR_DIRECTORY_TOKEN", unavailable)):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    data = await plane_post(
        dict(target, email=body.email), None, operation="operator/reset-recipient",
        token_env_var="PLANE_USER_OPERATOR_DIRECTORY_TOKEN", operator_session=session,
        unavailable=unavailable, max_bytes=4096,
        errors={403: "Current network administrator required", 404: "User not found",
                409: "Password reset identity mismatch"},
    )
    email = data.get("email") if isinstance(data, dict) else None
    if (not isinstance(email, str) or not email.strip() or data != dict(target, email=email)
            or email.strip().casefold() != body.email.strip().casefold()):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return email


async def record_reset_mail(tenant, session, body):
    target = dict(tenant_id=str(tenant), user_id=str(body.user_id))
    unavailable = "Password reset already requested, audit unconfirmed"
    data = await plane_post(
        dict(target, reason=body.reason), None, operation="operator/reset-mail-audit",
        token_env_var="PLANE_USER_OPERATOR_EDIT_TOKEN", operator_session=session,
        unavailable=unavailable,
    )
    if data != dict(target, recorded=True) or data["recorded"] is not True:
        raise HTTPException(503, unavailable, headers=NO_STORE)


async def soft_delete(tenant_id, session, user_id, reason):
    if not session or not session.strip():
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    if not reason.strip():
        raise HTTPException(422, "Reason required", headers=NO_STORE)
    target = dict(tenant_id=str(tenant_id), user_id=str(user_id))
    unavailable = "Operator soft delete unavailable"
    data = await plane_post(
        dict(target, reason=reason), None, operation="operator/soft-delete",
        token_env_var="PLANE_USER_OPERATOR_EDIT_TOKEN", operator_session=session,
        unavailable=unavailable, errors={403: "Current network administrator required", 404: "User not found"},
    )
    try:
        if (not isinstance(data, dict) or set(data) != {*target, "deleted_at", "banned"}
                or any(data[key] != value for key, value in target.items())
                or type(data["banned"]) is not bool or not isinstance(data["deleted_at"], str)
                or datetime.fromisoformat(data["deleted_at"]).tzinfo is None):
            raise ValueError()
    except ValueError:
        raise HTTPException(503, unavailable, headers=NO_STORE) from None
    return dict(user_id=str(user_id), deleted_at=data["deleted_at"], banned=data["banned"])


async def suspend(tenant_id, session, entry, reason):
    if not session or not session.strip():
        raise HTTPException(403, "Operator session required", headers=NO_STORE)
    unavailable = "Suspension audit unavailable"
    data = await plane_post(
        dict(entry, tenant_id=str(tenant_id), reason=reason), None, operation="operator/suspend",
        token_env_var="PLANE_USER_OPERATOR_EDIT_TOKEN", operator_session=session,
        unavailable=unavailable, errors={403: "Current network administrator required"}, max_bytes=4096,
    )
    if (not isinstance(data, dict) or set(data) != {"tenant_id", "suspend", "ban_rows"}
            or data["tenant_id"] != str(tenant_id) or data["suspend"] != entry
            or type(data["ban_rows"]) is not int or data["ban_rows"] < 0):
        raise HTTPException(503, unavailable, headers=NO_STORE)
    return dict(suspend=entry, ban_rows=data["ban_rows"])
