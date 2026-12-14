"""当前登录用户资料：email / tier / ES256 公钥指纹 + 一句话简介编辑。

为 dashboard.html 的用户中心面板提供数据。隐私纪律：
- 只返回/更新 email、tier、short_bio 与公钥指纹，不含任何资产/账户字段；
- tier 实时取该用户最新一张未过期凭证，不冗余到 users；
- holder 指纹算法与 register.html 的 generateHolderKey() 完全一致：
  SHA-256(x_bytes || y_bytes) 的 base64url 前 16 个字符。
- PUT /me 只允许改 short_bio，且限制 50 个字符以内（防止塞入资产/广告信息）。
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.db.session import get_db
from app.models.credential import Credential
from app.models.user import User
from app.payments.entitlement import entitlement_snapshot

router = APIRouter(prefix="/me", tags=["me"])

BIO_MAX_LEN = 50


class UpdateMeRequest(BaseModel):
    """V3.0：仅允许修改一句话简介，硬限 50 字。extra 字段一律拒绝。"""

    short_bio: str = Field(default="", min_length=0, max_length=BIO_MAX_LEN)

    model_config = {"extra": "forbid"}


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


def holder_fingerprint(holder_public_jwk: str | None) -> str | None:
    """与前端一致的 ES256 公钥指纹；无公钥或格式异常时返回 None。"""
    if not holder_public_jwk:
        return None
    try:
        jwk = json.loads(holder_public_jwk)
        raw_x = _b64url_decode(jwk["x"])
        raw_y = _b64url_decode(jwk["y"])
        digest = hashlib.sha256(raw_x + raw_y).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")[:16]
    except (ValueError, KeyError, TypeError):
        return None


@router.get("")
async def get_me(
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> Response:
    user = (
        await db.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        return JSONResponse(status_code=404, content={"error": "user_not_found"})

    credential = (
        await db.execute(
            select(Credential)
            .where(
                Credential.user_id == user_id,
                Credential.expires_at > datetime.now(timezone.utc),
            )
            .order_by(Credential.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    # Founding Member is a PAYMENT honour, not a tier. It is derived from a
    # paid order (Paddle or Dodo -- same table) and never from credentials.
    # A paid-but-unverified user therefore still shows "Unverified" in the
    # identity card. See RED LINE: payment never grants a tier.
    snapshot = await entitlement_snapshot(db, user_id)

    # Reserved catalogue keys are optional strings. Guard the type so a legacy
    # row / test double can never produce a non-serialisable value in /me.
    avatar_frame = getattr(user, "avatar_frame", None)
    family_crest = getattr(user, "family_crest", None)
    if not isinstance(avatar_frame, str):
        avatar_frame = None
    if not isinstance(family_crest, str):
        family_crest = None

    payload: dict[str, Any] = {
        "id": str(user.id),
        "email": user.email,
        "tier": credential.tier if credential is not None else None,
        "holder_fingerprint": holder_fingerprint(user.holder_public_jwk),
        "short_bio": user.short_bio or "",
        "founding_member": snapshot["founding"],
        # Node flag is server-side; next-catalogue asset keys are reserved
        # only (no upload/write API in this release).
        "is_genesis_node": bool(getattr(user, "is_genesis_node", False)),
        "avatar_frame": avatar_frame,
        "family_crest": family_crest,
    }
    return JSONResponse(status_code=200, content=payload)


@router.put("")
async def update_me(
    payload: UpdateMeRequest,
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """更新当前用户的一句话简介。

    - 只允许 short_bio，长度 0~50（Pydantic 校验，超长返回 422）；
    - 仅改本人行，写库后立即回读，响应只含 short_bio，不泄漏其他字段；
    - 与其他接口一致：鉴权失败由依赖注入抛 401，用户不存在返回 404。
    """
    # SELECT 与写入统一放进同一事务，避免隐式事务导致 InvalidRequestError。
    async with db.begin():
        user = (
            await db.execute(select(User).where(User.id == user_id))
        ).scalar_one_or_none()
        if user is None:
            return JSONResponse(status_code=404, content={"error": "user_not_found"})
        user.short_bio = payload.short_bio
        new_bio = user.short_bio or ""

    return JSONResponse(status_code=200, content={"short_bio": new_bio})


__all__ = ["router", "holder_fingerprint", "UpdateMeRequest", "BIO_MAX_LEN"]
