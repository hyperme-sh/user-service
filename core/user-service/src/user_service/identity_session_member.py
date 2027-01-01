"""Current identity membership for independently verified browser session facts."""
from dataclasses import dataclass
import uuid

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from user_service import plane_host_bans, tenant_directory
from user_service.registration_ban_fixture import SUBJECT as REGISTRATION_BAN_SUBJECT


@dataclass(frozen=True, slots=True)
class SessionMemberGrant:
    user_id: uuid.UUID


async def authorize_session_member(subject: str, tenant_id: uuid.UUID, session: AsyncSession) -> SessionMemberGrant | None:
    if subject == REGISTRATION_BAN_SUBJECT:
        return None
    from user_service.authority_routes import enabled
    if enabled():
        from user_service.identity_tenant_switch import authorize_tenant_switch
        from auth_service.schemas import AuthMeResponse
        grant = await authorize_tenant_switch(AuthMeResponse(sub=subject), tenant_id, session)
        return SessionMemberGrant(user_id=grant.user_id) if grant and grant.user_id else None
    return await plane_session_member(subject, tenant_id, None)


async def plane_session_member(subject: str, tenant_id: uuid.UUID, caller: str | None) -> SessionMemberGrant | None:
    if subject == REGISTRATION_BAN_SUBJECT:
        return None
    try:
        member = await tenant_directory.find_profile(tenant_id, subject, caller=caller)
    except HTTPException as exc:
        if exc.status_code == 403:
            return None
        raise
    if member is None:
        return None
    query = dict(tenant_id=str(tenant_id), request_id=str(uuid.uuid4()),
                 users=[str(member.id)], groups=[], devices=[])
    if await plane_host_bans.predicate(query, caller):
        return None
    return SessionMemberGrant(user_id=member.id)
