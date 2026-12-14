"""极简登录态：Redis 里的短期 Bearer session token。

设计取舍（MVP）：
- 不手写 JWT，token 是 256-bit 随机串，服务端 Redis 白名单校验，天然可即时吊销；
- Redis key 用 sha256(token)，即使 key 空间泄漏也无法反推可用 token；
- TTL 固定 30 分钟，不做滑动续期（避免长期驻留）。

安全边界：session 只证明"是谁"，不含任何 tier/资产信息；tier 一律实时查库。
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any
from uuid import UUID

from fastapi import Depends, Header, HTTPException, status

from app.core.config import settings
from app.db.redis_client import get_redis

_SESSION_PREFIX = "sess:"


def session_key(token: str) -> str:
    """Redis key：只存 token 的 sha256，避免 key 泄漏等价于 token 泄漏。"""
    return _SESSION_PREFIX + hashlib.sha256(token.encode("utf-8")).hexdigest()


async def issue_session(redis: Any, user_id: UUID) -> str:
    """签发 session token（TTL = SESSION_TTL_S）。"""
    token = secrets.token_urlsafe(32)
    await redis.set(
        session_key(token),
        json.dumps({"user_id": str(user_id)}, separators=(",", ":")),
        ex=settings.SESSION_TTL_S,
    )
    return token


async def read_session(redis: Any, token: str) -> UUID | None:
    """读取 token 对应的 user_id；不存在/过期返回 None。"""
    raw = await redis.get(session_key(token))
    if raw is None:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        return UUID(json.loads(raw)["user_id"])
    except (KeyError, ValueError, TypeError):
        return None


async def get_current_user_id(
    authorization: str | None = Header(default=None),
    redis: Any = Depends(get_redis),
) -> UUID:
    """FastAPI 依赖：从 Authorization: Bearer <token> 解析当前用户。

    缺失或失效一律 401，不区分原因（避免向攻击者泄漏 token 是否存在）。
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="missing_session"
        )
    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="missing_session"
        )
    user_id = await read_session(redis, token)
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_session"
        )
    return user_id


__all__ = [
    "get_current_user_id",
    "issue_session",
    "read_session",
    "session_key",
]
