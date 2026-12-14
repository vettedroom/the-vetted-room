"""验证会话模型。

对应 .codebuddy/rules/01-data.md 的 verification_sessions 表定义。
回调只允许更新 target_tier / result / proof_hash / concluded_at。
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class VerificationSession(Base):
    __tablename__ = "verification_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False
    )
    target_tier: Mapped[str] = mapped_column(String(10), nullable=False)
    data_source: Mapped[str] = mapped_column(Text, nullable=False)
    zkme_account: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    proof_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    concluded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "target_tier IN ('A8', 'A9')",
            name="ck_verification_sessions_target_tier",
        ),
        CheckConstraint(
            "data_source IN ('zktls_zkme', 'zktls_primus')",
            name="ck_verification_sessions_data_source",
        ),
        CheckConstraint(
            "result IN ('pending', 'passed', 'failed')",
            name="ck_verification_sessions_result",
        ),
    )
