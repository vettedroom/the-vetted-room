"""Stripe legacy 纯函数回归（当前支付通道是 Creem）。

保留这些用例是为了守住旧网关的签名与密钥门槛逻辑，防止将来回切时静默退化。
业务路由已不再调用 stripe_client。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time

import pytest

from app.core.config import settings
from app.payments.stripe_client import (
    StripeConfigurationError,
    is_stripe_configured,
    verify_webhook_signature,
)

# 测试用假密钥一律从环境变量读取，源码里不硬编码任何 sk_/whsec_ 字面量。
# 环境变量未设置时回退到合成占位串（纯测试夹具，不是任何真实凭据）。
# 前缀必须保持 sk_test_ / sk_live_ 才能覆盖 _secret_key() 的分支逻辑。
SECRET = os.environ.get("TEST_STRIPE_WEBHOOK_SECRET", "whsec_local_test_secret")
TEST_KEY = os.environ.get("TEST_STRIPE_SECRET_KEY", "sk_test_local_fixture")
LIVE_KEY = os.environ.get("TEST_STRIPE_LIVE_KEY", "sk_live_local_fixture")


def _signature(payload: bytes, timestamp: int | None = None, secret: str = SECRET) -> str:
    ts = timestamp if timestamp is not None else int(time.time())
    digest = hmac.new(
        secret.encode("utf-8"),
        str(ts).encode("ascii") + b"." + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"t={ts},v1={digest}"


def test_webhook_signature_accepts_valid_header():
    payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
    assert verify_webhook_signature(payload, _signature(payload), SECRET) is True


def test_webhook_signature_rejects_tampered_body():
    payload = b'{"id":"evt_1","type":"checkout.session.completed"}'
    header = _signature(payload)
    assert verify_webhook_signature(payload + b" ", header, SECRET) is False


def test_webhook_signature_rejects_replay_outside_tolerance():
    payload = b'{"id":"evt_1"}'
    old = int(time.time()) - 3600
    assert verify_webhook_signature(payload, _signature(payload, old), SECRET, 300) is False


def test_webhook_signature_rejects_missing_or_empty_inputs():
    payload = b'{"id":"evt_1"}'
    assert verify_webhook_signature(payload, None, SECRET) is False
    assert verify_webhook_signature(payload, _signature(payload), "") is False
    assert verify_webhook_signature(payload, "t=abc,v1=x", SECRET) is False


def test_stripe_config_gate(monkeypatch):
    monkeypatch.setattr(settings, "STRIPE_SECRET_KEY", "")
    monkeypatch.setattr(settings, "STRIPE_PRICE_ID", "")
    assert is_stripe_configured() is False

    monkeypatch.setattr(settings, "STRIPE_SECRET_KEY", LIVE_KEY)
    assert is_stripe_configured() is False

    monkeypatch.setattr(settings, "STRIPE_PRICE_ID", "price_123")
    assert is_stripe_configured() is True

    monkeypatch.setattr(settings, "STRIPE_SECRET_KEY", TEST_KEY)
    monkeypatch.setattr(settings, "STRIPE_ALLOW_TEST_KEYS", False)
    assert is_stripe_configured() is False
    monkeypatch.setattr(settings, "STRIPE_ALLOW_TEST_KEYS", True)
    assert is_stripe_configured() is True


def test_test_key_raises_when_not_allowed(monkeypatch):
    from app.payments.stripe_client import _secret_key

    monkeypatch.setattr(settings, "STRIPE_SECRET_KEY", TEST_KEY)
    monkeypatch.setattr(settings, "STRIPE_ALLOW_TEST_KEYS", False)
    with pytest.raises(StripeConfigurationError):
        _secret_key()
