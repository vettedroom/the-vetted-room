"""ALLOW_MOCK 演示后门开关测试。

契约：
- ENABLE_MOCK_DEMO=true            -> 普通签发可用，force 也自然可用
- ENABLE_MOCK_DEMO=false, ALLOW_MOCK=true  -> 只有 force=1 可用（演示期）
- ENABLE_MOCK_DEMO=false, ALLOW_MOCK=false -> force=1 也返回 404（上线态）
"""

from __future__ import annotations

import uuid
import httpx
import pytest
from fastapi import HTTPException

from app.api.v1 import demo
from app.core.config import settings
from app.main import app


class _Boom(Exception):
    """守卫放行后触碰数据库时抛出，用于区分「被拦」与「放行」。"""


class _ExplodingDB:
    def begin(self) -> None:  # pragma: no cover - 只为触发异常
        raise _Boom("reached database layer")


def _client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


@pytest.mark.asyncio
async def test_force_is_rejected_when_allow_mock_is_off(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", False)

    with pytest.raises(HTTPException) as excinfo:
        await demo.demo_issue_a8(
            user_id=uuid.uuid4(), db=_ExplodingDB(), force=True
        )
    assert excinfo.value.status_code == 404
    # 响应体只允许返回通用 404，不能暴露「这里曾有演示后门」
    assert excinfo.value.detail == "Not Found"


@pytest.mark.asyncio
async def test_force_reaches_issuance_when_allow_mock_is_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", True)

    response = await demo.demo_issue_a8(
        user_id=uuid.uuid4(), db=_ExplodingDB(), force=True
    )
    # 守卫已放行：走到 db.begin() 才炸，被兜底成 500 而不是 404
    assert response.status_code == 500


@pytest.mark.asyncio
async def test_plain_issuance_still_needs_enable_mock_demo(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", True)

    with pytest.raises(HTTPException) as excinfo:
        await demo.demo_issue_a8(user_id=uuid.uuid4(), db=_ExplodingDB(), force=False)
    assert excinfo.value.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("enable_demo", "allow_mock", "available", "force_allowed"),
    [
        (True, True, True, True),
        (True, False, True, False),
        (False, True, True, True),
        (False, False, False, False),
    ],
)
async def test_status_endpoint_reports_switches(
    monkeypatch, enable_demo, allow_mock, available, force_allowed
):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", enable_demo)
    monkeypatch.setattr(settings, "ALLOW_MOCK", allow_mock)

    async with _client() as client:
        response = await client.get("/api/v1/demo/status")

    assert response.status_code == 200
    body = response.json()
    assert body == {
        "available": available,
        "mock_enabled": enable_demo,
        "force_allowed": force_allowed,
    }
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_primus_config_exposes_allow_mock(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", True)

    # 直接调用路由函数，避开 passkey / session 依赖
    from app.api.v1.primus import primus_config

    config = await primus_config(uuid.uuid4())
    assert config.mock_enabled is True
    assert config.force_allowed is True


def test_mock_available_is_shared_by_both_switches(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", False)
    assert demo._mock_available() is False

    monkeypatch.setattr(settings, "ALLOW_MOCK", True)
    assert demo._mock_available() is True

    monkeypatch.setattr(settings, "ALLOW_MOCK", False)
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", True)
    assert demo._mock_available() is True
