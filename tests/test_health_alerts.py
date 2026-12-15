"""健康检查与异常告警测试：脱敏、去重、探针不泄漏内部信息。"""

from __future__ import annotations

import json
import logging
import os

import httpx
import pytest

from app.core.config import settings
from app.core.logging import AlertHandler, redact, send_alert
from app.main import app

# 脱敏测试用的合成密钥样本：从环境变量读取，缺省用纯测试占位串。
# 这是喂给 redact() 的输入样本，不是任何真实凭据。
REDACT_TEST_KEY = os.environ.get("TEST_STRIPE_REDACT_KEY", "sk_live_fixtureplaceholder001")


def test_redact_strips_credentials_and_pii():
    text = (
        "user.alice@example.com used Bearer abc.def.ghi with "
        + REDACT_TEST_KEY
        + " and token=abcd1234efgh5678 "
        + "plus "
        + "a" * 40
    )
    clean = redact(text)
    assert "alice@example.com" not in clean
    assert "abc.def.ghi" not in clean
    assert REDACT_TEST_KEY not in clean
    assert "token=abcd1234efgh5678" not in clean
    assert "<hex>" in clean
    assert "<email>" in clean


def test_alert_handler_dedups_same_error(monkeypatch):
    import app.core.logging as logging_module

    captured: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        logging_module, "send_alert", lambda *args: captured.append(args)
    )
    handler = AlertHandler()
    record = logging.LogRecord(
        "vettedroom.test", logging.ERROR, __file__, 1, "boom %s", ("once",), None
    )
    handler.emit(record)
    handler.emit(record)
    handler._queue.join()
    assert len(captured) == 1
    assert captured[0][0] == "ERROR"
    assert "boom once" in captured[0][2]


def test_alert_handler_ignores_info(monkeypatch):
    import app.core.logging as logging_module

    captured: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        logging_module, "send_alert", lambda *args: captured.append(args)
    )
    handler = AlertHandler()
    handler.handle(
        logging.LogRecord(
            "vettedroom.test", logging.INFO, __file__, 1, "just info", (), None
        )
    )
    handler._queue.join()
    assert captured == []


def test_webhook_payload_format(monkeypatch):
    import app.core.logging as logging_module

    sent = []
    monkeypatch.setattr(
        logging_module.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeResponse(sent, a[0].data),
    )
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_URL", "https://hooks.example.test/x")
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_FORMAT", "generic")
    monkeypatch.setattr(settings, "ALERT_SMTP_HOST", "")
    send_alert("ERROR", "vettedroom.test", "contact ceo@example.com")
    assert len(sent) == 1
    body = json.loads(sent[0])
    assert body["service"] == "vetted-room"
    assert "ceo@example.com" not in json.dumps(body)


class _FakeResponse:
    def __init__(self, sink, data):
        self._sink = sink
        self._data = data

    def __enter__(self):
        self._sink.append(self._data)
        return self

    def __exit__(self, *args):
        return False

    def read(self, _n=1):
        return b""


@pytest.mark.asyncio
async def test_readiness_probe_shape_and_no_secrets():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health/ready")
    # 未跑 lifespan 时状态列表可能是 degraded，两种都算探针正常工作。
    assert response.status_code in (200, 503)
    body = response.json()
    assert set(body["checks"]) == {"database", "cache", "status_list"}
    assert body["status"] in ("ok", "degraded")
    lowered = json.dumps(body).lower()
    for leak in ("dsn", "password", "secret", "redis://", "postgresql", "sqlite"):
        assert leak not in lowered
    assert response.headers["cache-control"] == "no-store"
