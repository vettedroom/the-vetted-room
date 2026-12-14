"""支付订单与 Webhook 幂等记录（Stripe Checkout 框架）。

隐私纪律：
- 不存卡号、不存 Stripe 返回的完整 payload、不存客户邮箱/账单地址；
- 只保留「订单 ↔ 用户 ↔ 价格 ↔ 金额/币种 ↔ 状态」这些对账必需的最小字段；
- 用户注销时 payment_orders.user_id 置 NULL（物理脱敏），财务事实按法定保存期保留。

payment_events 用 Stripe 的 event.id 做主键：Webhook 至少一次投递，
重复事件插入唯一键冲突即视为已处理，天然幂等，不会重复发货。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class PaymentOrder(Base):
    __tablename__ = "payment_orders"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    # nullable：注销后断开与个人的关联，但保留交易事实用于财务/税务合规。
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=True, index=True
    )
    stripe_session_id: Mapped[str] = mapped_column(
        String(128), nullable=False, unique=True
    )
    price_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # pending | paid | canceled | expired | refunded
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending", server_default="pending"
    )
    amount_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    currency: Mapped[str | None] = mapped_column(String(8), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'paid', 'canceled', 'expired', 'refunded')",
            name="ck_payment_orders_status",
        ),
    )


class PaymentEvent(Base):
    __tablename__ = "payment_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    stripe_session_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


__all__ = ["PaymentEvent", "PaymentOrder"]
