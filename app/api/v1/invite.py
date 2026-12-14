"""邀请码校验接口：只读校验，不消耗使用次数。"""

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.invite_code import InviteCode
from app.schemas.invite import InviteValidateRequest, InviteValidateResponse

router = APIRouter(prefix="/invite", tags=["invite"])


def _normalize_expiry(value: datetime) -> datetime:
    """ naïve datetime 按 UTC 处理，避免与 aware datetime 比较报错。 """
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


@router.post("/validate", response_model=InviteValidateResponse)
async def validate_invite(
    payload: InviteValidateRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """校验邀请码有效性，返回邀请人 ID；不修改 used_count。"""
    result = await db.execute(
        select(InviteCode).where(InviteCode.code == payload.code)
    )
    invite = result.scalar_one_or_none()

    if invite is None:
        raise HTTPException(status_code=404, detail="invite_code_not_found")
    if not invite.is_active:
        return InviteValidateResponse(valid=False, reason="inactive")
    if invite.expires_at is not None and _normalize_expiry(invite.expires_at) < datetime.now(timezone.utc):
        return InviteValidateResponse(valid=False, reason="expired")
    if invite.used_count >= invite.max_uses:
        return InviteValidateResponse(valid=False, reason="exhausted")

    return InviteValidateResponse(valid=True, inviter_id=invite.inviter_id)
