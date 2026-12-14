"""状态列表（IETF Token Status List）的持久化模型。

两张表共同构成状态列表的唯一事实来源（source of truth）：

- ``status_list_state``：单行（id=1），保存分配游标 ``next_index`` 与位图容量 ``size``。
  取号必须在数据库里原子自增，否则并发请求会拿到同一个 index，
  导致两张凭证共用一个状态位、撤销一张就误伤另一张。
- ``credential_status``：一张凭证一行，``status_index`` 主键、``credential_id`` 唯一。
  ``state`` 直接对应位图里的那一位（0 = VALID，1 = INVALID）。

隐私：两张表都不含任何资产、账户、邮箱字段，只有「凭证 UUID ↔ 索引 ↔ 位值」。

进程内存只作读缓存：openvc 的 ``verify_credential`` 是同步 API，
验签回调里没有机会 await 数据库，所以读路径必须走内存。
"""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Integer,
    SmallInteger,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class StatusListState(Base):
    """状态列表全局状态：单行表，所有取号都通过它原子自增。"""

    __tablename__ = "status_list_state"

    # 固定为 1：用单行表 + 原子 UPDATE ... RETURNING 实现跨进程安全取号。
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    next_index: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    size: Mapped[int] = mapped_column(
        Integer, nullable=False, default=65536, server_default="65536"
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint("id = 1", name="ck_status_list_state_single_row"),
    )


class CredentialStatus(Base):
    """单张凭证的状态位：索引有唯一约束，凭证 ID 也有唯一约束（幂等分配）。"""

    __tablename__ = "credential_status"

    # autoincrement=False：避免 SQLite 把 INTEGER PRIMARY KEY 当成 rowid 自增列。
    status_index: Mapped[int] = mapped_column(
        Integer, primary_key=True, autoincrement=False
    )
    credential_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    state: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=0, server_default="0"
    )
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
        # 位值只能是 0（VALID）或 1（INVALID）；其余值会让位图语义失效。
        CheckConstraint("state IN (0, 1)", name="ck_credential_status_state"),
        CheckConstraint("status_index >= 0", name="ck_credential_status_index"),
    )


__all__ = ["CredentialStatus", "StatusListState"]
