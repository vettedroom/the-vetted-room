"""用户注册的请求/响应模型。

阶段 2：password 为测试用明文占位输入，直接落库到 password_placeholder；
禁止用于真实鉴权，后续阶段重构为哈希 + WebAuthn。
"""

import uuid

from pydantic import BaseModel, Field, field_validator


class UserRegisterRequest(BaseModel):
    invite_code: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=255)
    display_name: str | None = Field(default=None, max_length=100)
    # 注册已改为 Passkey-only：浏览器不再提交密码。
    # 保留为可选字段，兼容旧客户端；缺省时由接口写入占位值（不参与任何鉴权）。
    password: str | None = Field(default=None, max_length=255)

    @field_validator("email")
    @classmethod
    def check_email_shape(cls, value: str) -> str:
        """仅做最基础的格式校验，避免引入 email-validator 额外依赖。"""
        if "@" not in value or value.startswith("@") or value.endswith("@"):
            raise ValueError("invalid email")
        return value


class UserRegisterResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    # 阶段 6：一次性 Passkey 绑定凭据（Redis TTL ENROLLMENT_TTL_S，GETDEL 消费）
    enrollment_token: str
    enrollment_expires_in: int
