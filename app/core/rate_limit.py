"""防刷与限流（纯 ASGI 中间件，不改任何业务路由）。

为什么放在 ASGI 层：
- 注册/验签接口是恶意脚本的首要目标，必须在路由解析、请求体读取之前就掐掉；
- BaseHTTPMiddleware 对 streaming 响应有缓冲坑，纯 ASGI 更可控。

三层防护：
1. 频次限流：按「客户端 IP + 规则组」滑动窗口计数（memory）或固定窗口（Redis Lua）；
2. 体积上限：Content-Length 预检 + chunked body 累计，超限直接 413；
3. 时长上限：单个请求整体 wait_for，超时 504，防慢速请求占满连接池。

后端故障时 **fail-open**（打 ERROR 交给告警通道），绝不因为 Redis 抖动把全站打成 500。
Slowloris 那种「慢慢发 header」的攻击由 nginx 的 client_header_timeout 处理，
本中间件管的是应用层能看见的部分。
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from app.core.config import settings

logger = logging.getLogger("vettedroom.ratelimit")

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


class RequestBodyTooLarge(Exception):
    """chunked 请求体超过上限，由中间件转成 413。"""


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    degraded: bool = False


@dataclass(frozen=True)
class RateRule:
    name: str
    pattern: re.Pattern[str]
    limit: int
    window_s: int


# 规则按优先级从上到下匹配；第一个命中即生效。
# 注册和 Passkey 最严（撞库/超发邀请码），验签次之（第三方验签器可能批量请求）。
RULES: tuple[RateRule, ...] = (
    RateRule("register", re.compile(r"^/api/v1/user/register/?$"), 5, 60),
    RateRule("passkey", re.compile(r"^/api/v1/auth/passkey/"), 10, 60),
    RateRule("verify", re.compile(r"^/api/v1/credential/present/"), 30, 60),
    RateRule("primus", re.compile(r"^/api/v1/primus/"), 20, 60),
    RateRule("demo", re.compile(r"^/api/v1/demo/"), 10, 60),
    RateRule("checkout", re.compile(r"^/api/v1/billing/checkout/?$"), 10, 60),
    RateRule("reconcile", re.compile(r"^/api/v1/billing/reconcile/?$"), 12, 60),
    RateRule("admin", re.compile(r"^/api/v1/admin/"), 30, 60),
    # 就绪探针会查 DB，不能像 /health 那样完全豁免；给一个宽松但存在的配额，
    # 防止有人拿它当免费的数据库压测入口。UptimeRobot 每 5 分钟一次远低于此。
    RateRule("readiness", re.compile(r"^/health/ready/?$"), 60, 60),
)
DEFAULT_RULE = RateRule("default", re.compile(r"^/api/"), 120, 60)

# UptimeRobot / 第三方验签器 / 支付网关（Paddle、Dodo）服务器回调不能被限流误伤。
_EXEMPT_EXACT = frozenset(
    {
        "/health",
        "/health/",
        "/api/v1/health",
        "/api/v1/billing/webhook",
        "/api/v1/dodo/webhook",
        "/favicon.ico",
    }
)
_EXEMPT_PREFIXES = ("/static/", "/status/")


def match_rule(path: str) -> RateRule | None:
    """返回该路径应套用的规则；豁免路径返回 None。"""
    if path in _EXEMPT_EXACT or path.startswith(_EXEMPT_PREFIXES):
        return None
    for rule in RULES:
        if rule.pattern.search(path):
            return rule
    if DEFAULT_RULE.pattern.search(path):
        return DEFAULT_RULE
    return None  # 页面 HTML 不限流（静态页由 nginx 缓存承担）


_REDIS_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
return {current, ttl}
"""


class RateLimiter:
    """双后端计数器：memory（本地/单进程）与 redis（生产/多进程共享）。"""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()
        self._redis: Any | None = None
        self._backend: str | None = None

    def _client(self) -> Any | None:
        backend = settings.CACHE_BACKEND.strip().lower()
        if backend == "memory":
            return None
        if backend == "redis":
            if self._redis is None:
                import redis.asyncio as aioredis

                self._redis = aioredis.from_url(
                    settings.REDIS_URL, decode_responses=False
                )
            self._backend = "redis"
            return self._redis
        raise RuntimeError(f"unsupported CACHE_BACKEND={backend!r}")

    async def _memory_check(self, key: str, limit: int, window_s: int) -> RateDecision:
        now = time.monotonic()
        async with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= now - window_s:
                bucket.popleft()
            if len(bucket) >= limit:
                retry = max(1, int(bucket[0] + window_s - now) + 1)
                return RateDecision(False, limit, 0, retry)
            bucket.append(now)
            return RateDecision(True, limit, max(0, limit - len(bucket)), 0)

    async def _redis_check(self, key: str, limit: int, window_s: int) -> RateDecision:
        import redis.asyncio as aioredis  # noqa: F401 - 确保依赖已加载

        client = self._client()
        assert client is not None
        result = await client.eval(_REDIS_LUA, 1, f"rl:{key}", window_s * 1000)
        current, ttl_ms = int(result[0]), int(result[1])
        if current > limit:
            return RateDecision(False, limit, 0, max(1, (ttl_ms + 999) // 1000))
        return RateDecision(True, limit, max(0, limit - current), 0)

    async def allow(self, key: str, limit: int, window_s: int) -> RateDecision:
        try:
            if self._client() is None:
                return await self._memory_check(key, limit, window_s)
            return await self._redis_check(key, limit, window_s)
        except Exception:  # noqa: BLE001 - fail-open：限流后端挂了不能拖垮业务
            logger.exception("rate limiter backend unavailable; failing open")
            return RateDecision(True, limit, limit, 0, degraded=True)


_limiter = RateLimiter()


def _headers_lower(raw: list[tuple[bytes, bytes]]) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in raw}


def client_ip(scope: Scope, headers: dict[str, str]) -> str:
    """取客户端 IP。只有显式开启 RATE_LIMIT_TRUST_PROXY 才读 XFF，防伪造绕过。"""
    client = scope.get("client")
    peer = str(client[0]) if client and client[0] else "unknown"
    if not settings.RATE_LIMIT_TRUST_PROXY:
        return peer
    forwarded = headers.get("x-forwarded-for")
    if not forwarded:
        return peer
    parts = [part.strip() for part in forwarded.split(",") if part.strip()]
    if not parts:
        return peer
    depth = max(1, settings.RATE_LIMIT_TRUSTED_PROXY_DEPTH)
    return parts[max(0, len(parts) - depth)]


async def _send_json(send: Send, status: int, payload: bytes, extra: list[tuple[bytes, bytes]]) -> None:
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode("ascii")),
        (b"cache-control", b"no-store"),
        *extra,
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


class RateLimitMiddleware:
    """ASGI 中间件：限流 + 体积上限 + 超时。"""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not settings.RATE_LIMIT_ENABLED:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        headers = _headers_lower(scope.get("headers", []))

        # 1) 体积预检（带 Content-Length 的请求）
        max_body = settings.RATE_LIMIT_MAX_BODY_BYTES
        try:
            declared = int(headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        if declared > max_body:
            await _send_json(send, 413, b'{"error":"payload_too_large"}', [])
            return

        rule = match_rule(path)
        decision: RateDecision | None = None
        if rule is not None:
            ip = client_ip(scope, headers)
            decision = await _limiter.allow(
                f"{rule.name}:{ip}", rule.limit, rule.window_s
            )
            if not decision.allowed:
                extra = [
                    (b"retry-after", str(decision.retry_after).encode("ascii")),
                    (b"x-ratelimit-limit", str(rule.limit).encode("ascii")),
                    (b"x-ratelimit-remaining", b"0"),
                    (b"x-ratelimit-reset", str(decision.retry_after).encode("ascii")),
                ]
                await _send_json(send, 429, b'{"error":"rate_limited"}', extra)
                return

        # 2) chunked body 累计 + 3) 整体超时
        started = False
        body_bytes = 0

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                if decision is not None:
                    extra = [
                        (b"x-ratelimit-limit", str(decision.limit).encode("ascii")),
                        (b"x-ratelimit-remaining", str(decision.remaining).encode("ascii")),
                    ]
                    message = {
                        **message,
                        "headers": [*message.get("headers", []), *extra],
                    }
            await send(message)

        async def guarded_receive() -> Message:
            nonlocal body_bytes
            message = await receive()
            if message["type"] == "http.request" and method in {"POST", "PUT", "PATCH"}:
                body_bytes += len(message.get("body", b"") or b"")
                if body_bytes > max_body:
                    raise RequestBodyTooLarge()
            return message

        timeout = settings.RATE_LIMIT_REQUEST_TIMEOUT_S
        try:
            await asyncio.wait_for(
                self.app(scope, guarded_receive, guarded_send), timeout=timeout
            )
        except asyncio.TimeoutError:
            logger.warning("request timed out | path=%s", path)
            if not started:
                await _send_json(send, 504, b'{"error":"request_timeout"}', [])
        except RequestBodyTooLarge:
            logger.warning("request body exceeded limit | path=%s", path)
            if not started:
                await _send_json(send, 413, b'{"error":"payload_too_large"}', [])


__all__ = [
    "RateDecision",
    "RateLimitMiddleware",
    "RateLimiter",
    "RateRule",
    "RULES",
    "client_ip",
    "match_rule",
]
