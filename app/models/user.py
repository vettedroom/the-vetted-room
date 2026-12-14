"""用户模型。

阶段 2：password_placeholder 为临时明文占位字段，禁止用于真实鉴权；
后续阶段重构为密码哈希 + WebAuthn Passkey。
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    display_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    password_placeholder: Mapped[str] = mapped_column(String(255), nullable=False)
    invite_code_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("invite_codes.id"), nullable=False
    )

    # 阶段 5：WebAuthn Passkey 与应用侧 ES256 holder 密钥（阶段 4 凭证 cnf 绑定）。
    # 全部 nullable，兼容阶段 2 已存在的用户行。
    passkey_credential_id: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    passkey_public_key: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    passkey_sign_count: Mapped[int] = mapped_column(nullable=False, default=0, server_default="0")
    holder_public_jwk: Mapped[str | None] = mapped_column(Text, nullable=True)
    holder_private_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 阶段 6：会员目录展示用的一句话简介（不承载任何资产信息）
    short_bio: Mapped[str | None] = mapped_column(String(200), nullable=True)

    # Genesis Trust Node：运营侧显式授予的治理标识，绝不来自注册/前端入参。
    # 只有该标识为 true 的会员才可使用 /api/v1/node/* 的特权 API。
    is_genesis_node: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )

    # 下一期 C 端流水变现预留：头像框与家族徽章只存服务端目录中的资产 key，
    # 不存图片二进制、不存任何资产/金额信息。本版不开放写入接口。
    avatar_frame: Mapped[str | None] = mapped_column(String(64), nullable=True)
    family_crest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
