"""邀请码校验的请求/响应模型。"""

import uuid

from pydantic import BaseModel, Field


class InviteValidateRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class InviteValidateResponse(BaseModel):
    valid: bool
    inviter_id: uuid.UUID | None = None
    reason: str | None = None
