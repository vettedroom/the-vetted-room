"""缓存层：memory（本地单进程）与 redis（云端多进程共享）双后端。

按 settings.CACHE_BACKEND 分派：
- memory -> 进程内字典 MemoryCache（本地开发 / 测试）
- redis   -> redis.asyncio 客户端（decode_responses=False，与 MemoryCache 接口一致）

两种后端对外接口完全相同：
    await cache.set(key, value, ex=ttl)
    await cache.get(key)      -> bytes | None
    await cache.getdel(key)   -> bytes | None（原子一次性消费，Redis GETDEL）
    await cache.delete(key)   -> int

因此 app/auth/* 与 app/api/v1/* 中所有 `redis: Any = Depends(get_redis)`
的业务代码无需任何改动。challenge / enrollment token / Bearer session 在
redis 模式下跨 worker 共享——这是开多 worker 的前提之一。
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.core.config import settings


class MemoryCache:
    """最小异步 KV 缓存：set(ex=TTL) / get / getdel / delete + 惰性过期。

    value 统一存 bytes，与 redis 客户端 decode_responses=False 的行为一致。
    getdel 用 asyncio.Lock 保证「读并删」原子，防重放语义等价于 Redis GETDEL。
    """

    def __init__(self) -> None:
        self._store: dict[str, tuple[bytes, float | None]] = {}
        self._lock = asyncio.Lock()

    def _alive(self, key: str) -> bool:
        entry = self._store.get(key)
        if entry is None:
            return False
        expires = entry[1]
        if expires is not None and expires <= time.monotonic():
            self._store.pop(key, None)
            return False
        return True

    async def set(self, key: str, value: Any, ex: int | None = None) -> None:
        if isinstance(value, str):
            value = value.encode("utf-8")
        raw = bytes(value)
        expires = time.monotonic() + ex if ex is not None else None
        async with self._lock:
            self._store[key] = (raw, expires)

    async def get(self, key: str) -> bytes | None:
        async with self._lock:
            if not self._alive(key):
                return None
            return self._store[key][0]

    async def getdel(self, key: str) -> bytes | None:
        async with self._lock:
            if not self._alive(key):
                return None
            return self._store.pop(key)[0]

    async def delete(self, key: str) -> int:
        async with self._lock:
            existed = self._alive(key)
            self._store.pop(key, None)
            return 1 if existed else 0

    def keys(self) -> list[str]:
        """返回当前未过期的 key（测试 / 排障用）。redis 后端无此方法。"""
        return [key for key in list(self._store) if self._alive(key)]


_memory_cache: MemoryCache | None = None
_redis_cache: Any | None = None


def get_redis_client() -> MemoryCache | Any:
    """返回缓存单例：按 CACHE_BACKEND 分派，函数名保留兼容业务代码。"""
    global _memory_cache, _redis_cache
    backend = settings.CACHE_BACKEND.strip().lower()
    if backend == "redis":
        if _redis_cache is None:
            # 延迟 import：本地未安装 redis 或走 memory 时不触发。
            import redis.asyncio as aioredis

            _redis_cache = aioredis.from_url(
                settings.REDIS_URL, decode_responses=False
            )
        return _redis_cache
    if backend == "memory":
        if _memory_cache is None:
            _memory_cache = MemoryCache()
        return _memory_cache
    raise RuntimeError(
        f"CACHE_BACKEND={backend!r} 不支持；仅支持 'memory' 或 'redis'"
    )


async def get_redis():
    """FastAPI 依赖注入：每个请求共享同一缓存客户端。"""
    yield get_redis_client()


async def close_redis() -> None:
    """应用关闭时释放 redis 连接池（memory 后端为空操作）。"""
    global _redis_cache
    if _redis_cache is not None:
        await _redis_cache.aclose()
        _redis_cache = None


def reset_cache() -> None:
    """清空本地内存缓存（测试隔离 / 模拟服务重启）。"""
    global _memory_cache
    _memory_cache = MemoryCache()


__all__ = [
    "MemoryCache",
    "get_redis",
    "get_redis_client",
    "reset_cache",
    "close_redis",
]
