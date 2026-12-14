"""Creem REST 网关（Checkout / Webhook 注册 / Webhook 验签）。

只用已有依赖 httpx + 标准库 hmac/hashlib，不引入 creem SDK，零 pip install。

与 Stripe 的三处关键差异（已按 Creem 官方文档核对）：
1. 认证头是 ``x-api-key``，不是 Bearer；
2. ``creem_test_`` 密钥必须打到 https://test-api.creem.io，
   正式密钥打到 https://api.creem.io，打错网关必然 401；
3. Webhook 签名是 ``creem-signature`` = HMAC_SHA256(secret, **原始 body**).hexdigest()，
   **没有时间戳、没有重放窗口**，因此幂等只能靠 event.id（本项目用 payment_events 主键）。

安全约定：
- API Key / Webhook Secret 永不下发前端、永不进日志、永不打印到 stdout；
- Webhook 原始 payload 不落库、不打日志，只取 id / eventType / object 的最小字段；
- 缺 Key 时所有调用 fail-closed，不产生任何外联请求。
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from typing import Any

import httpx

from app.core.config import settings

logger = logging.getLogger("vettedroom.creem")

LIVE_BASE = "https://api.creem.io"
TEST_BASE = "https://test-api.creem.io"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
# Creem 对默认 Python UA 会返回 403，所有请求必须带可识别的 User-Agent。
_USER_AGENT = "vettedroom-billing/1.0"


class CreemConfigurationError(RuntimeError):
    """Creem 未配置或配置不合法。"""


class CreemGatewayError(RuntimeError):
    """Creem API 调用失败；对外只暴露 code，不回显上游原始错误。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def api_key() -> str:
    key = (settings.CREEM_API_KEY or "").strip()
    if not key:
        raise CreemConfigurationError("creem_not_configured")
    if not key.startswith("creem_"):
        raise CreemConfigurationError("creem_invalid_api_key")
    return key


def is_test_mode(key: str | None = None) -> bool:
    k = key if key is not None else (settings.CREEM_API_KEY or "").strip()
    return k.startswith("creem_test_")


def api_base(key: str | None = None) -> str:
    override = (settings.CREEM_API_BASE or "").strip().rstrip("/")
    if override:
        return override
    return TEST_BASE if is_test_mode(key) else LIVE_BASE


def is_creem_configured() -> bool:
    """给 /billing/config 与 Admin health 用：只回答「能不能付款」。"""
    try:
        api_key()
        return bool((settings.CREEM_PRODUCT_ID or "").strip())
    except CreemConfigurationError:
        return False


def webhook_secret_configured() -> bool:
    return bool((settings.CREEM_WEBHOOK_SECRET or "").strip())


def verify_webhook_signature(
    payload: bytes,
    signature_header: str | None,
    secret: str | None = None,
) -> bool:
    """校验 creem-signature：HMAC_SHA256(secret, raw_body)，64 位 hex，常量时间比较。

    - 空 secret 一律拒绝（空密钥会让 HMAC 可被任意伪造）；
    - 必须用原始 body，验签前不得解析/重新序列化 JSON；
    - hex 大小写不敏感；非法格式先挡掉，避免把非 ASCII 传给 compare_digest。
    """
    whsec = (secret if secret is not None else (settings.CREEM_WEBHOOK_SECRET or "")).strip()
    if not whsec or not signature_header:
        return False
    signature = signature_header.strip()
    if not _HEX64.match(signature):
        return False
    expected = hmac.new(whsec.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.lower())


def _headers(key: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-api-key": key,
        "User-Agent": _USER_AGENT,
    }


async def create_checkout(
    *,
    user_id: str,
    product_id: str,
    request_id: str,
    success_url: str,
) -> dict[str, Any]:
    """创建 Checkout，返回 {id, url, request_id, mode}。

    product_id 来自服务端配置，接口不接受任何前端定价参数。
    request_id 是我们自己生成的关联键，Creem 会在 webhook 里原样回传。
    只带内部 user_id 到 metadata，不传邮箱/姓名等个人信息给第三方。
    """
    key = api_key()
    base = api_base(key)
    body: dict[str, Any] = {
        "product_id": product_id,
        "request_id": request_id,
        "success_url": success_url,
        "metadata": {"user_id": user_id},
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{base}/v1/checkouts", json=body, headers=_headers(key)
            )
    except httpx.HTTPError:
        logger.warning("creem checkout request failed | kind=network_error")
        raise CreemGatewayError("creem_unreachable") from None

    if response.status_code >= 400:
        # 只记状态码，绝不打印上游 body（可能含客户信息）。
        logger.warning("creem checkout rejected | status=%s", response.status_code)
        raise CreemGatewayError("creem_rejected")

    try:
        data = response.json()
        checkout_id = str(data["id"])
        url = str(data["checkout_url"])
    except (ValueError, KeyError, TypeError):
        raise CreemGatewayError("creem_bad_response") from None

    if not checkout_id or not url.startswith("https://"):
        raise CreemGatewayError("creem_bad_response")
    return {
        "id": checkout_id,
        "url": url,
        "request_id": str(data.get("request_id") or request_id),
        "mode": str(data.get("mode") or ("test" if is_test_mode(key) else "live")),
    }


def create_webhook_endpoint(
    *,
    url: str,
    events: list[str],
    name: str,
    key: str | None = None,
    base: str | None = None,
    client: Any | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """同步调用 POST /v1/webhooks 注册端点。

    返回 {id, secret, url, events, mode}。**secret 只在创建这一次返回**，
    调用方必须立刻持久化；重复注册会生成新端点且拿不到旧 secret。

    client 参数供离线测试注入 fake，不传则自建 httpx.Client 并在结束后关闭。
    """
    api_key_value = key or api_key()
    endpoint_base = (base or api_base(api_key_value)).rstrip("/")
    payload = {
        "url": url,
        "delivery_mode": "http",
        "name": name,
        "events": events,
    }

    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        try:
            response = http.post(
                f"{endpoint_base}/v1/webhooks",
                json=payload,
                headers=_headers(api_key_value),
            )
        except httpx.HTTPError:
            raise CreemGatewayError("creem_unreachable") from None
    finally:
        if owns_client:
            http.close()

    status = int(getattr(response, "status_code", 0))
    if status >= 400:
        if status in (401, 403):
            code = "creem_webhook_scope_denied"
        elif status == 429:
            code = "creem_rate_limited"
        elif status == 409:
            code = "creem_webhook_exists"
        else:
            code = "creem_rejected"
        logger.warning("creem webhook registration rejected | status=%s", status)
        raise CreemGatewayError(code)

    try:
        data = response.json()
    except (ValueError, AttributeError):
        raise CreemGatewayError("creem_bad_response") from None

    secret = str((data or {}).get("secret") or "")
    if not secret:
        raise CreemGatewayError("creem_missing_secret")
    return {
        "id": str((data or {}).get("id") or ""),
        "secret": secret,
        "url": str((data or {}).get("url") or url),
        "events": list((data or {}).get("events") or events),
        "mode": str((data or {}).get("mode") or ("test" if is_test_mode(api_key_value) else "live")),
    }


__all__ = [
    "CreemConfigurationError",
    "CreemGatewayError",
    "LIVE_BASE",
    "TEST_BASE",
    "api_base",
    "api_key",
    "create_checkout",
    "create_webhook_endpoint",
    "is_creem_configured",
    "is_test_mode",
    "verify_webhook_signature",
    "webhook_secret_configured",
]
