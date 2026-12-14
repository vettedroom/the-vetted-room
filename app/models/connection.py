"""会员连接模型（请求-批准制）。

红线：`status` 的取值**不包含 declined**。decline 直接写 closed，
库内不存在"被拒绝"这一可枚举状态，任何查询路径都不可能泄漏拒绝语义。
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Connection(Base):
    __tablename__ = "connections"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    requester_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default="pending"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'closed')",
            name="ck_connections_status",
        ),
        CheckConstraint(
            "requester_id <> target_id", name="ck_connections_no_self_request"
        ),
        Index("ix_connections_target_status", "target_id", "status"),
        Index("ix_connections_requester_status", "requester_id", "status"),
    )
