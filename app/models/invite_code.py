"""邀请码模型。

阶段 2：仅承载邀请码的校验与次数扣减，不含任何鉴权逻辑。
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Uuid, func, text, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class InviteCode(Base):
    __tablename__ = "invite_codes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    inviter_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # default= 是 ORM 侧（INSERT 时由 SQLAlchemy 补值），server_default= 是
    # 数据库 DDL 侧的兜底。alembic 0001 早已有后者，但线上 SQLite 走
    # create_tables_sync.py 的 metadata.create_all —— 之前模型缺 server_default，
    # 导致新库建出来的这三列没有 DB 级默认值。两处都补齐才能双底座一致。
    max_uses: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    used_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
