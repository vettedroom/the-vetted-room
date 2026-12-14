"""层级凭证模型（阶段 5）。

存 openvc 签发的 SD-JWT VC 紧凑串及其状态列表索引。
隐私纪律：只存凭证本身与元信息，禁止存任何原始资产/账户字段。
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Credential(Base):
    __tablename__ = "credentials"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False, index=True
    )
    session_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("verification_sessions.id"), nullable=False, unique=True
    )
    tier: Mapped[str] = mapped_column(String(2), nullable=False)
    sd_jwt: Mapped[str] = mapped_column(Text, nullable=False)
    status_index: Mapped[int] = mapped_column(nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="active", server_default="active"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("tier IN ('A8', 'A9')", name="ck_credentials_tier"),
        CheckConstraint(
            "status IN ('active', 'revoked')", name="ck_credentials_status"
        ),
    )
