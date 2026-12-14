"""演示后门的「环境硬闸门」回归测试。

契约：生产环境（ENVIRONMENT=production 或 PADDLE_ENVIRONMENT=production）
一律关闭 Mock 通道，无论 ALLOW_MOCK / ENABLE_MOCK_DEMO 填什么；只有非生产
环境才允许这两个开关生效。conftest 已把测试默认环境设为 test。

Paddle 的 API Key 没有 test/live 前缀，所以判据从「creem_live_ 密钥」
改成「PADDLE_ENVIRONMENT 显式声明 production」。这两个来源任一命中即生产。
"""

from __future__ import annotations

import logging
import uuid

import httpx
import pytest
from fastapi import HTTPException

from app.api.v1 import demo
from app.core import config
from app.core.config import settings
from app.main import _warn_about_release_flags, app


class _Boom(Exception):
    """守卫放行后触碰数据库时抛出，用于区分「被拦」与「放行」。"""


class _ExplodingDB:
    def begin(self) -> None:  # pragma: no cover
        raise _Boom("reached database layer")


def _set(monkeypatch, env: str, paddle_env: str, *, enable: bool, allow: bool) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", env)
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", paddle_env)
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", enable)
    monkeypatch.setattr(settings, "ALLOW_MOCK", allow)


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    )


# --- is_production --------------------------------------------------------

@pytest.mark.parametrize("value", ["production", "PRODUCTION", "prod", "live", " production "])
def test_environment_name_marks_production(monkeypatch, value):
    monkeypatch.setattr(settings, "ENVIRONMENT", value)
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    assert config.is_production() is True


def test_paddle_production_marks_production_even_without_env(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "production")
    assert config.is_production() is True


def test_sandbox_environment_is_not_production(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    assert config.is_production() is False


def test_all_mock_gates_are_closed_in_production(monkeypatch):
    _set(monkeypatch, "production", "sandbox", enable=True, allow=True)
    assert config.mock_channel_enabled() is False
    assert config.mock_force_allowed() is False
    assert config.plain_mock_issue_allowed() is False


# --- issue-a8 -------------------------------------------------------------

@pytest.mark.asyncio
async def test_force_is_rejected_in_production_even_with_allow_mock(monkeypatch):
    _set(monkeypatch, "production", "sandbox", enable=False, allow=True)
    with pytest.raises(HTTPException) as excinfo:
        await demo.demo_issue_a8(
            user_id=uuid.uuid4(), db=_ExplodingDB(), force=True
        )
    assert excinfo.value.status_code == 404


@pytest.mark.asyncio
async def test_plain_issue_is_rejected_in_production(monkeypatch):
    _set(monkeypatch, "production", "sandbox", enable=True, allow=False)
    with pytest.raises(HTTPException) as excinfo:
        await demo.demo_issue_a8(
            user_id=uuid.uuid4(), db=_ExplodingDB(), force=False
        )
    assert excinfo.value.status_code == 404


@pytest.mark.asyncio
async def test_paddle_production_alone_closes_the_backdoor(monkeypatch):
    _set(monkeypatch, "", "production", enable=False, allow=True)
    with pytest.raises(HTTPException):
        await demo.demo_issue_a8(
            user_id=uuid.uuid4(), db=_ExplodingDB(), force=True
        )


@pytest.mark.asyncio
async def test_staging_still_allows_force(monkeypatch):
    _set(monkeypatch, "staging", "sandbox", enable=False, allow=True)
    response = await demo.demo_issue_a8(
        user_id=uuid.uuid4(), db=_ExplodingDB(), force=True
    )
    assert response.status_code == 500  # passed the gate, hit the DB


# --- capability endpoints -------------------------------------------------

@pytest.mark.asyncio
async def test_demo_status_is_all_false_in_production(monkeypatch):
    _set(monkeypatch, "production", "sandbox", enable=True, allow=True)
    async with _client() as client:
        body = (await client.get("/api/v1/demo/status")).json()
    assert body == {
        "available": False,
        "mock_enabled": False,
        "force_allowed": False,
    }


@pytest.mark.asyncio
async def test_primus_config_is_closed_in_production(monkeypatch):
    from app.api.v1.primus import primus_config

    _set(monkeypatch, "production", "sandbox", enable=True, allow=True)
    cfg = await primus_config(uuid.uuid4())
    assert cfg.mock_enabled is False
    assert cfg.force_allowed is False


@pytest.mark.asyncio
async def test_admin_health_reports_release_flags(monkeypatch):
    from app.api.v1.admin import admin_health

    _set(monkeypatch, "production", "sandbox", enable=False, allow=True)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", "A8")
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    body = await admin_health()
    assert body["production_mode"] is True
    assert body["mock_channel_enabled"] is False
    assert body["mock_flags_set_in_production"] is True
    assert body["creem_grant_tier_enabled"] is True
    assert body["paddle_configured"] is False  # no Price ID configured


# --- startup warnings -----------------------------------------------------

def test_startup_errors_when_mock_flags_set_in_production(monkeypatch, caplog):
    _set(monkeypatch, "production", "sandbox", enable=False, allow=True)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", "")
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    with caplog.at_level(logging.ERROR):
        _warn_about_release_flags()
    assert "MOCK BACKDOOR FLAGS ARE SET IN PRODUCTION" in caplog.text


def test_startup_warns_while_grant_tier_is_set(monkeypatch, caplog):
    _set(monkeypatch, "staging", "sandbox", enable=False, allow=False)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", "A8")
    with caplog.at_level(logging.WARNING):
        _warn_about_release_flags()
    assert "LEGACY PAYMENT-TO-TIER SWITCH IS SET" in caplog.text
    assert "never issue" in caplog.text


def test_startup_is_quiet_when_clean(monkeypatch, caplog):
    _set(monkeypatch, "production", "production", enable=False, allow=False)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", "")
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "pdl_ntfset_configured")
    with caplog.at_level(logging.WARNING):
        _warn_about_release_flags()
    assert caplog.text.strip() == ""


def test_startup_flags_missing_paddle_webhook_secret(monkeypatch, caplog):
    _set(monkeypatch, "production", "production", enable=False, allow=False)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", "")
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")
    monkeypatch.setattr("app.main.webhook_secret_configured", lambda: False)
    with caplog.at_level(logging.ERROR):
        _warn_about_release_flags()
    assert "PADDLE WEBHOOK SECRET MISSING IN PRODUCTION" in caplog.text
