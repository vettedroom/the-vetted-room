"""会员目录：id / tier / short_bio + 两枚非资产荣誉标识。

- tier 不冗余到 users，实时取该用户**当前有效**的 credentials 记录；
- 没有有效凭证（不存在或已过期）的用户不出现在目录中；
- 依赖 Bearer session（会员才能看目录）；
- Founding Member 与 Genesis Trust Node 都是荣誉标识，不携带金额、
  账户或财富排序信息；Founding 以 $299 阶梯订单推导，Node 由运营显式授予。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import and_, distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.db.session import get_db
from app.models.credential import Credential
from app.models.payment import PaymentOrder
from app.models.user import User
from app.payments.entitlement import can_access_directory
from app.payments.pricing import founding_price_ids

router = APIRouter(prefix="/members", tags=["members"])


@router.get("")
async def list_members(
    db: AsyncSession = Depends(get_db),
    viewer_id: UUID = Depends(get_current_user_id),
) -> Any:
    """会员目录（隐私红线：只有 id、tier、short_bio，无资产、无排序）。

    访问门禁在服务端：未付费且未验证的用户拿到 403 directory_locked。
    前端的锁定 UI 只是展示层，删掉 JS 也绕不过这道检查。
    """
    if not await can_access_directory(db, viewer_id):
        return JSONResponse(
            status_code=403,
            content={
                "error": "directory_locked",
                "detail": "The Member Directory unlocks once your membership payment is confirmed.",
                "upgrade_url": "/billing",
            },
        )

    # 每个用户最新一张未过期凭证
    latest = (
        select(
            Credential.user_id.label("uid"),
            func.max(Credential.created_at).label("ts"),
        )
        # SQLite 下 func.now() 渲染为 CURRENT_TIMESTAMP，与 ORM 写入的
        # 带微秒 datetime 字符串比较会有边界误差，统一用 Python 侧 UTC 时间。
        .where(Credential.expires_at > datetime.now(timezone.utc))
        .group_by(Credential.user_id)
        .subquery()
    )

    stmt = (
        select(
            User.id,
            Credential.tier,
            User.short_bio,
            User.is_genesis_node,
        )
        .join(latest, latest.c.uid == User.id)
        .join(
            Credential,
            and_(
                Credential.user_id == latest.c.uid,
                Credential.created_at == latest.c.ts,
            ),
        )
        .order_by(User.id)
    )

    rows = (await db.execute(stmt)).all()

    # Single aggregate query for the Founding honour; no per-member N+1 and
    # no amount/account fields ever leave the server.
    founding_ids = founding_price_ids()
    founding_holders: set[UUID] = set()
    if founding_ids:
        founding_holders = set(
            (
                await db.execute(
                    select(distinct(PaymentOrder.user_id)).where(
                        PaymentOrder.status == "paid",
                        PaymentOrder.price_id.in_(founding_ids),
                    )
                )
            ).scalars().all()
        )

    return {
        "members": [
            {
                "id": str(row[0]),
                "tier": row[1],
                "short_bio": row[2],
                "founding_member": row[0] in founding_holders,
                "is_genesis_node": bool(row[3]),
            }
            for row in rows
        ]
    }


__all__ = ["router"]
