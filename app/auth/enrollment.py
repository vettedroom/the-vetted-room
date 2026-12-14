"""注册后一次性 enrollment token：Passkey 绑定凭据。

- 由 `POST /api/v1/user/register` 在**同一事务内**签发（Redis 写失败则整体回滚，
  不会出现"有用户但无法绑定 Passkey"的孤儿状态）；
- 只有 token 与 WebAuthn challenge 指向同一用户时才能绑定（防跨用户劫持）；
- GETDEL 原子消费，绑定成功后立即失效。
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any
from uuid import UUID

from app.core.config import settings

_ENROLL_PREFIX = "enroll:"


def enrollment_key(token: str) -> str:
    """Redis key：只存 token 的 sha256，避免 key 泄漏等价于 token 泄漏。"""
    return _ENROLL_PREFIX + hashlib.sha256(token.encode("utf-8")).hexdigest()


async def issue_enrollment_token(redis: Any, user_id: UUID) -> tuple[str, int]:
    """签发一次性 enrollment token，返回 (token, ttl_seconds)。"""
    token = secrets.token_urlsafe(32)
    await redis.set(
        enrollment_key(token),
        json.dumps({"user_id": str(user_id)}, separators=(",", ":")),
        ex=settings.ENROLLMENT_TTL_S,
    )
    return token, settings.ENROLLMENT_TTL_S


async def read_enrollment_token(redis: Any, token: str) -> UUID | None:
    """只读探查 token（用于 enroll/options 阶段，不消费）。"""
    raw = await redis.get(enrollment_key(token))
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        return UUID(json.loads(raw)["user_id"])
    except (KeyError, ValueError, TypeError):
        return None


async def consume_enrollment_token(redis: Any, token: str) -> UUID | None:
    """GETDEL 消费 token；不存在/已用/过期返回 None。"""
    raw = await redis.getdel(enrollment_key(token))
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        return UUID(json.loads(raw)["user_id"])
    except (KeyError, ValueError, TypeError):
        return None


__all__ = [
    "consume_enrollment_token",
    "enrollment_key",
    "issue_enrollment_token",
    "read_enrollment_token",
]
