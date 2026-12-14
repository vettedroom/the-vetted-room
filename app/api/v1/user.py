"""用户注册接口：事务内校验邀请码、落库用户、原子扣减次数。

阶段 2：password 为测试用明文占位，直接存入 password_placeholder；
禁止用于真实鉴权，后续重构为哈希 + WebAuthn。
"""

from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.enrollment import issue_enrollment_token
from app.db.redis_client import get_redis
from app.db.session import get_db
from app.models.invite_code import InviteCode
from app.models.user import User
from app.schemas.user import UserRegisterRequest, UserRegisterResponse

router = APIRouter(prefix="/user", tags=["user"])


def _normalize_expiry(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


@router.post(
    "/register",
    response_model=UserRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_user(
    payload: UserRegisterRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    redis: Annotated[Any, Depends(get_redis)],
):
    """注册用户并扣减邀请码次数；全程单事务 + 行锁，防并发超发。

    阶段 6：同事务内顺带签发一次性 enrollment_token。
    Redis 写失败会连带回滚用户创建，避免"有用户但无法绑定 Passkey"的孤儿状态。
    """
    now = datetime.now(timezone.utc)

    try:
        async with db.begin():
            # 行锁：并发注册同一邀请码时串行化，避免超发
            result = await db.execute(
                select(InviteCode)
                .where(InviteCode.code == payload.invite_code)
                .with_for_update()
            )
            invite = result.scalar_one_or_none()

            if invite is None:
                raise HTTPException(status_code=404, detail="invite_code_not_found")
            if not invite.is_active:
                raise HTTPException(status_code=400, detail="invite_code_inactive")
            if invite.expires_at is not None and _normalize_expiry(invite.expires_at) < now:
                raise HTTPException(status_code=400, detail="invite_code_expired")
            if invite.used_count >= invite.max_uses:
                raise HTTPException(status_code=409, detail="invite_code_exhausted")

            user = User(
                email=payload.email,
                display_name=payload.display_name,
                password_placeholder=payload.password or "passkey-only",
                invite_code_id=invite.id,
                created_at=now,
                updated_at=now,
            )
            db.add(user)
            # flush 后 user.id 才可用
            await db.flush()

            # 条件扣减：再次守住 used_count < max_uses，rowcount=0 即超发
            updated = await db.execute(
                update(InviteCode)
                .where(
                    InviteCode.id == invite.id,
                    InviteCode.used_count < InviteCode.max_uses,
                )
                .values(used_count=InviteCode.used_count + 1)
            )
            if updated.rowcount != 1:
                raise HTTPException(status_code=409, detail="invite_code_exhausted")

            # 放在所有校验之后：避免校验失败时留下孤儿 token
            enrollment_token, enrollment_ttl = await issue_enrollment_token(redis, user.id)

        return UserRegisterResponse(
            user_id=user.id,
            email=user.email,
            enrollment_token=enrollment_token,
            enrollment_expires_in=enrollment_ttl,
        )
    except IntegrityError:
        raise HTTPException(status_code=409, detail="email_already_registered")
