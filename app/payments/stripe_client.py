"""Stripe REST 网关（Checkout Session + Webhook 验签）。

设计约束：
- 只用已有依赖 httpx + 标准库 hmac/hashlib，不引入 stripe-python；
- Secret Key 永不下发前端、永不进日志；
- Webhook 原始 payload 不落库、不打日志（只取 event.id / type / object.id）；
- 缺 Key 时所有调用 fail-closed，不产生任何外联请求。

Stripe 签名算法（官方）：
    signed_payload = "<t>.<raw_body>"
    expected = HMAC_SHA256(whsec, signed_payload).hexdigest()
    与 header 里的 v1 值做常量时间比较，并用 t 做重放窗口校验。
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
import uuid
from typing import Any

import httpx

from app.core.config import settings

logger = logging.getLogger("vettedroom.stripe")


class StripeConfigurationError(RuntimeError):
    """Stripe 未配置或配置不合法（如生产误用测试密钥）。"""


class StripeGatewayError(RuntimeError):
    """Stripe API 调用失败；对外只暴露 code，不回显上游原始错误。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _secret_key() -> str:
    key = (settings.STRIPE_SECRET_KEY or "").strip()
    if not key:
        raise StripeConfigurationError("stripe_not_configured")
    if key.startswith("sk_test_") and not settings.STRIPE_ALLOW_TEST_KEYS:
        raise StripeConfigurationError("stripe_test_key_in_production")
    if not key.startswith(("sk_live_", "sk_test_")):
        raise StripeConfigurationError("stripe_invalid_secret_key")
    return key


def is_stripe_configured() -> bool:
    """给前端 /billing/config 用：只回答「能不能付款」，不暴露任何密钥。"""
    try:
        _secret_key()
        return bool((settings.STRIPE_PRICE_ID or "").strip())
    except StripeConfigurationError:
        return False


def verify_webhook_signature(
    payload: bytes, signature_header: str | None, secret: str | None = None, tolerance_s: int | None = None
) -> bool:
    """校验 Stripe-Signature，时间窗内且 v1 匹配才返回 True。"""
    whsec = (secret or settings.STRIPE_WEBHOOK_SECRET or "").strip()
    if not whsec or not signature_header:
        return False

    parts: dict[str, list[str]] = {}
    for chunk in signature_header.split(","):
        key, sep, value = chunk.strip().partition("=")
        if sep and key:
            parts.setdefault(key, []).append(value)

    timestamps = parts.get("t") or []
    signatures = parts.get("v1") or []
    if not timestamps or not signatures:
        return False
    try:
        timestamp = int(timestamps[0])
    except (TypeError, ValueError):
        return False

    window = tolerance_s if tolerance_s is not None else settings.STRIPE_WEBHOOK_TOLERANCE_S
    if abs(int(time.time()) - timestamp) > window:
        return False

    signed_payload = str(timestamp).encode("ascii") + b"." + payload
    expected = hmac.new(
        whsec.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


async def create_checkout_session(
    *,
    user_id: str,
    price_id: str,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """创建 Checkout Session，返回 {id, url}。

    price_id 由调用方用服务端白名单校验过；这里不再信任前端传参。
    """
    key = _secret_key()
    base = (settings.STRIPE_API_BASE or "https://api.stripe.com").rstrip("/")
    mode = "subscription" if settings.STRIPE_CHECKOUT_MODE == "subscription" else "payment"

    form: dict[str, str] = {
        "mode": mode,
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
        "success_url": settings.STRIPE_SUCCESS_URL,
        "cancel_url": settings.STRIPE_CANCEL_URL,
        "client_reference_id": user_id,
        # 只带内部 user_id，不带邮箱/姓名/资产等个人信息。
        "metadata[user_id]": user_id,
    }
    headers = {
        "Authorization": f"Bearer {key}",
        "Idempotency-Key": idempotency_key or str(uuid.uuid4()),
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{base}/v1/checkout/sessions", data=form, headers=headers
            )
    except httpx.HTTPError:
        logger.warning("stripe checkout request failed | kind=network_error")
        raise StripeGatewayError("stripe_unreachable") from None

    if response.status_code >= 400:
        # 只记状态码与错误类型，绝不打印上游 body（可能含客户信息）。
        error_type = ""
        try:
            error_type = str((response.json().get("error") or {}).get("type") or "")
        except (ValueError, AttributeError):
            pass
        logger.warning(
            "stripe checkout rejected | status=%s type=%s", response.status_code, error_type[:64]
        )
        raise StripeGatewayError("stripe_rejected")

    try:
        data = response.json()
        session_id = str(data["id"])
        url = str(data["url"])
    except (ValueError, KeyError, TypeError):
        raise StripeGatewayError("stripe_bad_response") from None

    if not session_id.startswith("cs_") or not url.startswith("https://"):
        raise StripeGatewayError("stripe_bad_response")
    return {"id": session_id, "url": url}
