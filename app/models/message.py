"""会员私信模型（阶段 7 V2.0）。

隐私纪律：
- 私信只存在于**已建立连接（approved）**的双方之间；
- content 仅文本，不含任何资产/账户字段；
- closed 的连接保留历史消息（只读），不向 new 请求暴露。
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Message(Base):
    __tablename__ = "messages"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    connection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("connections.id"), nullable=False
    )
    sender_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id"), nullable=False
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("length(content) BETWEEN 1 AND 2000", name="ck_messages_content_len"),
        Index("ix_messages_connection_created", "connection_id", "created_at"),
    )
