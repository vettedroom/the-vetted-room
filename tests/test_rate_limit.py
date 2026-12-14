"""防刷与限流测试：规则分组、429、豁免路径、IP 伪造、fail-open。"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.core.rate_limit as rl
from app.core.config import settings


def test_rule_grouping():
    assert rl.match_rule("/api/v1/user/register").name == "register"
    assert rl.match_rule("/api/v1/auth/passkey/enroll").name == "passkey"
    assert rl.match_rule("/api/v1/credential/present/verify").name == "verify"
    assert rl.match_rule("/api/v1/primus/challenge").name == "primus"
    assert rl.match_rule("/api/v1/billing/checkout").name == "checkout"
    assert rl.match_rule("/api/v1/me").name == "default"
    # 页面 HTML 不限流，静态资源 / 探针 / Stripe 回调必须豁免
    assert rl.match_rule("/dashboard") is None
    assert rl.match_rule("/static/vendor/page-core/client_plugin.js") is None
    assert rl.match_rule("/status/1") is None
    assert rl.match_rule("/health") is None
    assert rl.match_rule("/api/v1/health") is None
    assert rl.match_rule("/api/v1/billing/webhook") is None
    # 就绪探针会查 DB，必须有自己的配额，不能被当成静态页豁免
    assert rl.match_rule("/health/ready").name == "readiness"


def test_client_ip_ignores_spoofed_xff_by_default(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_TRUST_PROXY", False)
    scope = {"client": ("203.0.113.9", 12345)}
    assert rl.client_ip(scope, {"x-forwarded-for": "1.2.3.4"}) == "203.0.113.9"


def test_client_ip_trusts_configured_proxy_depth(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_TRUST_PROXY", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_TRUSTED_PROXY_DEPTH", 1)
    scope = {"client": ("10.0.0.1", 1)}
    assert rl.client_ip(scope, {"x-forwarded-for": "198.51.100.7, 10.0.0.1"}) == "10.0.0.1"
    monkeypatch.setattr(settings, "RATE_LIMIT_TRUSTED_PROXY_DEPTH", 2)
    assert rl.client_ip(scope, {"x-forwarded-for": "198.51.100.7, 10.0.0.1"}) == "198.51.100.7"


def _limited_app(monkeypatch) -> FastAPI:
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    # 每个用例用全新计数器，避免跨用例串味。
    monkeypatch.setattr(rl, "_limiter", rl.RateLimiter())

    app = FastAPI()

    @app.post("/api/v1/user/register")
    async def register():
        return {"ok": True}

    @app.get("/api/v1/credential/present/verify")
    async def verify():
        return {"ok": True}

    app.add_middleware(rl.RateLimitMiddleware)
    return app


def test_register_is_429_after_limit(monkeypatch):
    client = TestClient(_limited_app(monkeypatch))
    for _ in range(5):
        assert client.post("/api/v1/user/register").status_code == 200
    blocked = client.post("/api/v1/user/register")
    assert blocked.status_code == 429
    assert blocked.json() == {"error": "rate_limited"}
    assert int(blocked.headers["retry-after"]) >= 1
    assert blocked.headers["x-ratelimit-limit"] == "5"
    assert blocked.headers["x-ratelimit-remaining"] == "0"


def test_verify_has_its_own_quota(monkeypatch):
    """验签与注册是独立桶：刷爆注册不应把第三方验签器一起挡掉。"""
    client = TestClient(_limited_app(monkeypatch))
    for _ in range(6):
        client.post("/api/v1/user/register")
    assert client.get("/api/v1/credential/present/verify").status_code == 200


def test_oversized_content_length_is_rejected(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_MAX_BODY_BYTES", 64)
    app = FastAPI()

    @app.post("/api/v1/user/register")
    async def register():
        return {"ok": True}

    app.add_middleware(rl.RateLimitMiddleware)
    client = TestClient(app)
    response = client.post("/api/v1/user/register", content=b"x" * 128)
    assert response.status_code == 413
    assert response.json() == {"error": "payload_too_large"}


def test_limiter_fails_open_on_backend_error(monkeypatch):
    """Redis 挂了不能把全站打成 500。"""
    monkeypatch.setattr(settings, "CACHE_BACKEND", "bogus")
    limiter = rl.RateLimiter()

    import asyncio

    decision = asyncio.run(limiter.allow("register:1.2.3.4", 5, 60))
    assert decision.allowed is True
    assert decision.degraded is True
